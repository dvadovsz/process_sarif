# Copyright 2026 PickNik Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import json
import tarfile

from process_sarif import report


def sarif(tool, rule_ids):
    return json.dumps({'version': '2.1.0', 'runs': [{
        'tool': {'driver': {'name': tool}},
        'results': [{
            'ruleId': rule_id,
            'level': 'warning',
            'message': {'text': rule_id},
            'locations': [{'physicalLocation': {
                'artifactLocation': {'uri': 'src/a.cpp'}, 'region': {'startLine': line}}}],
        } for line, rule_id in enumerate(rule_ids, start=1)],
    }]})


def make_archive_dir(root, files):
    """files maps (package, filename) to SARIF text; mirrors make_build_archive's layout."""
    root.mkdir(parents=True, exist_ok=True)
    (root / 'timestamp').write_text('20261227T194019Z\n')
    for (package, name), text in files.items():
        path = root / 'build' / package / 'test_results' / package / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


def test_counts_results_per_package_and_tool(tmp_path):
    root = make_archive_dir(tmp_path, {
        ('rcutils', 'cobra.sarif'): sarif('Cobra', ['R0', 'R0', 'R1']),
        ('rcutils', 'cppcheck.sarif'): sarif('cppcheck', ['nullPointer']),
        ('rclcpp', 'cppcheck.sarif'): sarif('cppcheck', []),
    })

    result = report.load_archive_dir(root)

    assert result['timestamp'] == '20261227T194019Z'
    assert result['tools'] == ['Cobra', 'cppcheck']
    cobra = result['packages']['rcutils']['Cobra']
    assert cobra['results'] == 3
    assert cobra['rules'] == {'R0': 2, 'R1': 1}
    assert cobra['levels'] == {'warning': 3}
    assert result['packages']['rclcpp'] == {'cppcheck': {'results': 0, 'levels': {}, 'rules': {}}}
    assert report.tool_totals(result) == {
        'Cobra': {'packages': 1, 'results': 3},
        'cppcheck': {'packages': 2, 'results': 1},
    }


def test_records_unparseable_sarif(tmp_path):
    root = make_archive_dir(tmp_path, {('rcl', 'cobra.sarif'): '{not json'})

    result = report.load_archive_dir(root)

    assert result['unparsed_sarif'] == ['build/rcl/test_results/rcl/cobra.sarif']
    assert result['packages'] == {'rcl': {}}


def test_reads_tar_bz2_archive(tmp_path):
    src = make_archive_dir(tmp_path / 'src', {('rcl', 'cobra.sarif'): sarif('Cobra', ['R0'])})
    archive = tmp_path / 'build_results.tar.bz2'
    with tarfile.open(archive, 'w:bz2') as tar:
        for path in src.iterdir():
            tar.add(path, arcname=path.name)

    result = report.load_archive(str(archive))

    assert result['packages']['rcl']['Cobra']['results'] == 1


def test_deltas_compare_with_previous_report(tmp_path):
    root = make_archive_dir(tmp_path, {('rcl', 'cobra.sarif'): sarif('Cobra', ['R0', 'R1'])})
    previous = {'timestamp': '20261226T000000Z',
                'packages': {'rcl': {'Cobra': {'results': 5}}}}

    result = report.load_archive_dir(root)
    report.add_deltas(result, previous)

    assert result['previous_timestamp'] == '20261226T000000Z'
    assert result['packages']['rcl']['Cobra']['delta'] == -3


def test_html_marks_tools_that_did_not_run_and_escapes_names(tmp_path):
    root = make_archive_dir(tmp_path, {
        ('rcl', 'cobra.sarif'): sarif('Cobra', ['<script>']),
        ('rcutils', 'cppcheck.sarif'): sarif('cppcheck', []),
    })

    page = report.render_html(report.load_archive_dir(root))

    assert '<tr><th>rcutils</th><td class="none">not run</td><td title="">0</td></tr>' in page
    assert '<script>' not in page
    assert '&lt;script&gt;' in page


def test_main_writes_json_and_html(tmp_path):
    root = make_archive_dir(tmp_path / 'archive', {
        ('rcl', 'cobra.sarif'): sarif('Cobra', ['R0']),
    })
    out = tmp_path / 'out'

    report.main([str(root), '-o', str(out)])

    written = json.loads((out / 'report.json').read_text())
    assert written['packages']['rcl']['Cobra']['results'] == 1
    assert 'rcl' in (out / 'index.html').read_text()


def test_records_sarif_with_an_unresolvable_artifact_index(tmp_path):
    bad = json.loads(sarif('Cobra', ['R0']))
    bad['runs'][0]['results'][0]['locations'][0]['physicalLocation']['artifactLocation'] = {
        'uri': 'src/a.cpp', 'index': 3}
    root = make_archive_dir(tmp_path, {('rcl', 'cobra.sarif'): json.dumps(bad)})

    result = report.load_archive_dir(root)

    assert result['unparsed_sarif'] == ['build/rcl/test_results/rcl/cobra.sarif']
