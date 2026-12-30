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

import io
import json
import tarfile

import pytest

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
    assert result['packages']['rclcpp'] == {
        'cppcheck': {'results': 0, 'levels': {}, 'rules': {}, 'examples': {}}}
    assert report.tool_totals(result) == {
        'Cobra': {'packages': 1, 'results': 3, 'status': {'findings': 1, 'none': 1}},
        'cppcheck': {'packages': 2, 'results': 1, 'status': {'findings': 1, 'clean': 1}},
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

    fresh = report.load_archive_dir(root)
    report.add_deltas(fresh, {'packages': {'rcl': {}}})
    assert 'delta' not in fresh['packages']['rcl']['Cobra']


def test_html_marks_tools_that_did_not_run_and_escapes_names(tmp_path):
    root = make_archive_dir(tmp_path, {
        ('rcl', 'cobra.sarif'): sarif('Cobra', ['<script>']),
        ('rcutils', 'cppcheck.sarif'): sarif('cppcheck', []),
    })

    page = report.render_html(report.load_archive_dir(root))

    assert ('<tr><th>rcutils</th><td class="none">not run</td>'
            '<td class="clean" title="">no findings</td></tr>') in page
    assert page.count('<script>') == 1  # only the page's own toggle script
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


def _broken(edit):
    data = json.loads(sarif('Cobra', ['R0']))
    edit(data['runs'][0])
    return json.dumps(data)


@pytest.mark.parametrize('text', [
    _broken(lambda run: run['results'][0].update(locations=[])),
    _broken(lambda run: run['results'][0].update(level=5)),
    '[' * 100000 + ']' * 100000,
], ids=['no-locations', 'non-string-level', 'deep-nesting'])
def test_records_sarif_the_parser_rejects(tmp_path, text):
    root = make_archive_dir(tmp_path, {('rcl', 'cobra.sarif'): text})

    result = report.load_archive_dir(root)

    assert result['unparsed_sarif'] == ['build/rcl/test_results/rcl/cobra.sarif']


def test_non_string_names_do_not_break_the_report(tmp_path):
    data = json.loads(sarif('Cobra', ['R0']))
    data['runs'][0]['tool']['driver']['name'] = 7
    data['runs'][0]['results'][0]['ruleId'] = ['R0']
    root = make_archive_dir(tmp_path, {('rcl', 'cobra.sarif'): json.dumps(data)})

    result = report.load_archive_dir(root)
    page = report.render_html(result)

    assert result['packages']['rcl']['7']['rules'] == {"['R0']": 1}
    assert '<th>7</th>' in page


def test_skips_empty_sarif(tmp_path):
    root = make_archive_dir(tmp_path, {('rcl', 'cobra.sarif'): ''})

    result = report.load_archive_dir(root)

    assert result['packages'] == {'rcl': {}}
    assert result['unparsed_sarif'] == []


def test_refuses_archive_members_outside_the_extraction_dir(tmp_path):
    archive = tmp_path / 'evil.tar.bz2'
    with tarfile.open(archive, 'w:bz2') as tar:
        member = tarfile.TarInfo('../evil')
        member.size = 4
        tar.addfile(member, io.BytesIO(b'evil'))

    with pytest.raises(tarfile.FilterError):
        report.load_archive(str(archive))
    assert not (tmp_path / 'evil').exists()


def test_status_separates_findings_config_errors_and_not_run():
    assert report.status('cppcheck', None) == ('none', 'not run')
    assert report.status('cppcheck', {'results': 0, 'rules': {}}) == ('clean', 'no findings')
    config_only = {'results': 4, 'rules': {'misra-config': 4}}
    assert report.status('cppcheck', config_only) == ('config', '4 config errors')
    mixed = {'results': 5, 'rules': {'misra-config': 4, 'nullPointer': 1}}
    assert report.status('cppcheck', mixed) == ('findings', '1 finding')
    # misra-config is a setup error only for cppcheck.
    assert report.status('other', config_only) == ('findings', '4 findings')


def test_cobra_rules_are_named_by_message(tmp_path):
    cobra = json.loads(sarif('Cobra', ['R17', 'R17', 'R4']))
    for index, result in enumerate(cobra['runs'][0]['results']):
        result['ruleId'] = f'R{index}'  # Cobra numbers its SARIF rules per result
    root = make_archive_dir(tmp_path, {('rcl', 'cobra.sarif'): json.dumps(cobra)})

    result = report.load_archive_dir(root)

    assert result['packages']['rcl']['Cobra']['rules'] == {'R17': 2, 'R4': 1}


KNOWN = """
[[finding]]
package = "rclcpp"
tool = "cppcheck"
rule = "danglingLifetime"
title = "Dangling lifetime in rclcpp"
url = "https://github.com/ros2/rclcpp/issues/1"

[[finding]]
package = "rcl"
tool = "cppcheck"
rule = "nullPointer"
title = "Fixed null pointer"
url = "https://github.com/ros2/rcl/issues/2"

[[gap]]
title = "IKOS is excluded from the nightly tests"
url = "https://github.com/space-ros/stacks/issues/104"
"""


def test_known_issues_mark_tracked_findings_and_make_the_summary_red(tmp_path):
    known_path = tmp_path / 'known_issues.toml'
    known_path.write_text(KNOWN)
    root = make_archive_dir(tmp_path / 'archive', {
        ('rclcpp', 'cppcheck.sarif'): sarif('cppcheck', ['danglingLifetime', 'missingReturn']),
        ('rcl', 'cppcheck.sarif'): sarif('cppcheck', []),
    })
    result = report.load_archive_dir(root)

    report.add_known_issues(result, report.load_known_issues(str(known_path)))
    summary = report.summarize(result)
    page = report.render_html(result)

    present = {i['package']: i['present'] for i in result['known_issues']['findings']}
    assert present == {'rclcpp': 1, 'rcl': 0}
    assert summary['status'] == 'red'
    checks = {c['name']: c for c in summary['checks']}
    assert checks['Tracked defects'] == {'name': 'Tracked defects', 'status': 'red',
                                         'detail': '1 of 2 tracked findings still present'}
    cell = ('<td class="tracked" title="danglingLifetime: 1, missingReturn: 1">'
            '2 findings, 1 tracked')
    assert cell in page
    assert ('<a target="_blank" rel="noopener noreferrer" '
            'href="https://github.com/space-ros/stacks/issues/104">IKOS is excluded') in page


def test_summary_is_green_only_with_nothing_to_report(tmp_path):
    root = make_archive_dir(tmp_path, {('rcl', 'cppcheck.sarif'): sarif('cppcheck', [])})
    result = report.load_archive_dir(root)

    assert report.summarize(result)['status'] == 'green'

    result['packages']['rcl']['cppcheck'] = {'results': 2, 'rules': {'misra-config': 2}}
    summary = report.summarize(result)
    assert summary['status'] == 'amber'
    assert {c['name']: c['detail'] for c in summary['checks']}['Analyzer setup'] == \
        '2 config errors in 1 package'


def test_known_issues_reject_an_entry_without_required_keys(tmp_path):
    known_path = tmp_path / 'known_issues.toml'
    known_path.write_text('[[finding]]\npackage = "rcl"\n')

    with pytest.raises(ValueError, match='missing tool, rule, title, url'):
        report.load_known_issues(str(known_path))


def test_summary_reports_the_change_since_the_previous_archive(tmp_path):
    root = make_archive_dir(tmp_path, {('rcl', 'cppcheck.sarif'): sarif('cppcheck', ['a', 'b'])})
    result = report.load_archive_dir(root)
    previous = {'timestamp': 'x', 'packages': {'rcl': {'cppcheck': {'results': 1}}}}
    report.add_deltas(result, previous)

    checks = {c['name']: c for c in report.summarize(result)['checks']}

    assert checks['Change since the previous archive'] == {
        'name': 'Change since the previous archive', 'status': 'amber',
        'detail': '1 more results where counts went up, +1 net across all tools'}


def test_an_increase_is_not_hidden_by_a_decrease_elsewhere(tmp_path):
    root = make_archive_dir(tmp_path, {
        ('a', 'cppcheck.sarif'): sarif('cppcheck', ['x'] * 6),
        ('b', 'cppcheck.sarif'): sarif('cppcheck', []),
    })
    result = report.load_archive_dir(root)
    previous = {'timestamp': 'x', 'packages': {'a': {'cppcheck': {'results': 1}},
                                               'b': {'cppcheck': {'results': 5}}}}
    report.add_deltas(result, previous)

    checks = {c['name']: c for c in report.summarize(result)['checks']}

    assert checks['Change since the previous archive']['status'] == 'amber'
    assert checks['Change since the previous archive']['detail'] == \
        '5 more results where counts went up, +0 net across all tools'


def test_an_archive_with_no_parsed_sarif_is_red(tmp_path):
    root = make_archive_dir(tmp_path, {('rcl', 'cppcheck.sarif'): ''})
    result = report.load_archive_dir(root)

    summary = report.summarize(result)

    assert summary['status'] == 'red'
    assert {c['name']: c['status'] for c in summary['checks']}['Analyzers run'] == 'red'


def test_a_tracked_finding_whose_tool_did_not_run_is_not_reported_as_fixed(tmp_path):
    known_path = tmp_path / 'known_issues.toml'
    known_path.write_text(KNOWN)
    root = make_archive_dir(tmp_path / 'archive', {
        ('rcl', 'cppcheck.sarif'): sarif('cppcheck', []),
    })
    result = report.load_archive_dir(root)

    report.add_known_issues(result, report.load_known_issues(str(known_path)))
    checks = {c['name']: c for c in report.summarize(result)['checks']}
    page = report.render_html(result)

    present = {i['package']: i['present'] for i in result['known_issues']['findings']}
    assert present == {'rclcpp': None, 'rcl': 0}
    assert checks['Tracked findings not checked']['status'] == 'amber'
    assert '<td class="none">not run</td><td>rclcpp</td>' in page


def test_known_issues_reject_unknown_tables_and_non_https_links(tmp_path):
    known_path = tmp_path / 'known_issues.toml'
    known_path.write_text('[[findings]]\ntitle = "typo"\n')
    with pytest.raises(ValueError, match='unknown tables findings'):
        report.load_known_issues(str(known_path))

    known_path.write_text('[[gap]]\ntitle = "x"\nurl = "javascript:alert(1)"\n')
    with pytest.raises(ValueError, match='not an https:// link'):
        report.load_known_issues(str(known_path))


def test_known_issue_text_is_escaped(tmp_path):
    root = make_archive_dir(tmp_path, {('rcl', 'cppcheck.sarif'): sarif('cppcheck', [])})
    result = report.load_archive_dir(root)
    report.add_known_issues(result, {'findings': [], 'gaps': [
        {'title': 'a "quoted" <b>gap</b>', 'url': 'https://example.com/?a=1&b="2"'}]})

    page = report.render_html(result)

    assert ('<a target="_blank" rel="noopener noreferrer" '
            'href="https://example.com/?a=1&amp;b=&quot;2&quot;">'
            'a &quot;quoted&quot; &lt;b&gt;gap&lt;/b&gt;</a>') in page


def test_findings_open_inline_under_their_package_row(tmp_path):
    root = make_archive_dir(tmp_path, {
        ('rcl', 'cppcheck.sarif'): sarif('cppcheck', ['nullPointer']),
        ('rcutils', 'cppcheck.sarif'): sarif('cppcheck', []),
    })

    page = report.render_html(report.load_archive_dir(root))

    toggle = ('<th><button type="button" class="toggle" aria-expanded="false" '
              'aria-controls="pkg-rcl">rcl</button></th>')
    assert toggle in page
    detail_row = page.index('<tr class="detail" id="pkg-rcl" hidden><td colspan="2">')
    assert page.index(toggle) < detail_row < page.index('<tr><th>rcutils</th>')
    assert 'cppcheck nullPointer' in page[detail_row:page.index('<tr><th>rcutils</th>')]


def test_tools_follow_the_fixed_order_and_unknown_tools_come_last(tmp_path):
    root = make_archive_dir(tmp_path, {
        ('rcl', 'a.sarif'): sarif('cppcheck', []),
        ('rcl', 'b.sarif'): sarif('ament_copyright', []),
        ('rcl', 'c.sarif'): sarif('Cobra', []),
        ('rcl', 'd.sarif'): sarif('clang-tidy', []),
    })
    result = report.load_archive_dir(root)

    assert report.ordered_tools(result) == ['ament_copyright', 'Cobra', 'cppcheck', 'clang-tidy']
    header = '<th>ament_copyright</th><th>Cobra</th><th>cppcheck</th><th>clang-tidy</th>'
    assert header in report.render_html(result)


def test_only_external_links_open_in_a_new_tab(tmp_path):
    root = make_archive_dir(tmp_path, {('rcl', 'a.sarif'): sarif('cppcheck', [])})
    result = report.load_archive_dir(root)
    report.add_known_issues(result, {'findings': [], 'gaps': [
        {'title': 'gap', 'url': 'https://example.com/gap'}]})

    page = report.render_html(result)

    assert '<a target="_blank" rel="noopener noreferrer" href="https://example.com/gap">' in page
    assert '<a href="https://' not in page
