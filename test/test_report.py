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

from process_sarif import findings, inputs, reader, report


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
        'cppcheck': {'results': 0, 'levels': {}, 'rules': {}, 'items': {}, 'categories': {}}}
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
    previous = {'version': report.REPORT_VERSION, 'timestamp': '20261226T000000Z',
                'packages': {'rcl': {'Cobra': {'results': 5}}}}

    result = report.load_archive_dir(root)
    report.add_deltas(result, previous)

    assert result['previous_timestamp'] == '20261226T000000Z'
    assert result['packages']['rcl']['Cobra']['delta'] == -3

    fresh = report.load_archive_dir(root)
    report.add_deltas(fresh, {'version': report.REPORT_VERSION, 'packages': {'rcl': {}}})
    assert 'delta' not in fresh['packages']['rcl']['Cobra']

    older = report.load_archive_dir(root)
    report.add_deltas(older, {**previous, 'version': 2})
    checks = {c['name']: c for c in report.summarize(older)['checks']}
    assert checks['Previous archive'] == {'name': 'Previous archive', 'status': 'amber',
                                          'detail': 'Not compared, because it is report version 2'}


def test_html_marks_tools_that_did_not_run_and_escapes_names(tmp_path):
    root = make_archive_dir(tmp_path, {
        ('rcl', 'cobra.sarif'): sarif('Cobra', ['<script>']),
        ('rcutils', 'cppcheck.sarif'): sarif('cppcheck', []),
    })

    page = report.render_html(report.load_archive_dir(root))

    assert ('<tr><th>rcutils</th><td class="none">not run</td>'
            '<td class="clean" title="" data-counts="{}" data-tracked="0">'
            '<span class="label">no findings</span>') in page
    assert page.count('<script>') == 2  # only the page's own theme and page scripts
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


def test_mistyped_values_are_checked_where_they_are_read(tmp_path):
    no_name = json.loads(sarif('Cobra', ['R0']))
    no_name['runs'][0]['tool']['driver']['name'] = 7
    odd = json.loads(sarif('cppcheck', ['nullPointer']))
    odd['runs'][0]['tool']['driver']['informationUri'] = 7
    odd['runs'][0]['results'][0]['ruleId'] = ['R0']
    root = make_archive_dir(tmp_path, {
        ('rcl', 'cobra.sarif'): json.dumps(no_name),
        ('rcl', 'cppcheck.sarif'): json.dumps(odd),
    })

    result = report.load_archive_dir(root)
    report.render_html(result)

    assert result['unparsed_sarif'] == ['build/rcl/test_results/rcl/cobra.sarif']
    assert result['packages']['rcl']['cppcheck']['rules'] == {"['R0']": 1}
    assert 'cppcheck' not in result['tool_info']


@pytest.mark.parametrize('line', ['</li><script>alert(1)</script><li>', '3', True, 2.5])
def test_a_line_number_that_is_not_an_integer_is_dropped(tmp_path, line):
    data = json.loads(sarif('cppcheck', ['nullPointer']))
    data['runs'][0]['results'][0]['locations'][0]['physicalLocation']['region'] = {
        'startLine': line}
    root = make_archive_dir(tmp_path, {('rcl', 'cppcheck.sarif'): json.dumps(data)})
    out = tmp_path / 'out'
    result = report.load_archive_dir(root)

    report.write_report(result, str(out))

    assert result['packages']['rcl']['cppcheck']['items']['nullPointer'][0]['line'] == -1
    page = (out / 'index.html').read_text()
    assert page.count('<script>') == 2  # only the page's own theme and page scripts
    assert 'alert' not in page + (out / 'packages' / 'rcl.json').read_text()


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
    cats = findings.Categories(inputs.DEFAULT_CONFIG)
    assert findings.status('cppcheck', None, cats) == ('none', 'not run')
    clean = {'categories': {}}
    assert findings.status('cppcheck', clean, cats) == ('clean', 'no findings')
    config_only = {'categories': {'setup': 4}}
    assert findings.status('cppcheck', config_only, cats) == ('config', '4 config errors')
    mixed = {'categories': {'setup': 4, 'findings': 1}}
    assert findings.status('cppcheck', mixed, cats) == ('findings', '1 finding')
    assert findings.status('cppcheck', mixed, cats, {'findings'}) == ('config', '4 config errors')
    # misra-config is a setup error only for cppcheck.
    assert cats.of('cppcheck', 'misra-config') == 'setup'
    assert cats.of('other', 'misra-config') == 'findings'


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

    report.add_known_issues(result, inputs.load_tables(str(known_path), ('finding', 'gap')))
    summary = report.summarize(result)
    page = report.render_html(result)

    present = {i['package']: i['present'] for i in result['known_issues']['findings']}
    assert present == {'rclcpp': 1, 'rcl': 0}
    assert summary['status'] == 'red'
    checks = {c['name']: c for c in summary['checks']}
    assert checks['Tracked defects'] == {'name': 'Tracked defects', 'status': 'red',
                                         'detail': '1 of 2 tracked findings still present'}
    cell = ('<td class="tracked" title="danglingLifetime: 1, missingReturn: 1" '
            'data-counts="{&quot;findings&quot;: 2}" data-tracked="1">'
            '<span class="label">2 findings, 1 tracked</span>')
    assert cell in page
    assert ('<a target="_blank" rel="noopener noreferrer" '
            'href="https://github.com/space-ros/stacks/issues/104">IKOS is excluded') in page


def test_summary_is_green_only_with_nothing_to_report(tmp_path):
    root = make_archive_dir(tmp_path, {('rcl', 'cppcheck.sarif'): sarif('cppcheck', [])})
    result = report.load_archive_dir(root)

    assert report.summarize(result)['status'] == 'green'

    result['packages']['rcl']['cppcheck'] = {
        'results': 2, 'rules': {'misra-config': 2}, 'categories': {'setup': 2}}
    summary = report.summarize(result)
    assert summary['status'] == 'amber'
    assert {c['name']: c['detail'] for c in summary['checks']}['Analyzer setup'] == \
        '2 config errors in 1 package'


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

    report.add_known_issues(result, inputs.load_tables(str(known_path), ('finding', 'gap')))
    checks = {c['name']: c for c in report.summarize(result)['checks']}
    page = report.render_html(result)

    present = {i['package']: i['present'] for i in result['known_issues']['findings']}
    assert present == {'rclcpp': None, 'rcl': 0}
    assert checks['Tracked findings not checked']['status'] == 'amber'
    assert '<td class="none">not run</td><td>rclcpp</td>' in page


def test_known_issue_text_is_escaped(tmp_path):
    root = make_archive_dir(tmp_path, {('rcl', 'cppcheck.sarif'): sarif('cppcheck', [])})
    result = report.load_archive_dir(root)
    report.add_known_issues(result, {'finding': [], 'gap': [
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
    detail_row = page.index(
        '<tr class="detail" id="pkg-rcl" data-package="rcl" hidden><td colspan="2">')
    assert page.index(toggle) < detail_row < page.index('<tr><th>rcutils</th>')
    assert 'cppcheck nullPointer' in page[detail_row:page.index('<tr><th>rcutils</th>')]


def test_tools_follow_the_configured_order_and_others_come_last(tmp_path):
    root = make_archive_dir(tmp_path, {
        ('rcl', 'a.sarif'): sarif('cppcheck', []),
        ('rcl', 'b.sarif'): sarif('ament_copyright', []),
        ('rcl', 'c.sarif'): sarif('Cobra', []),
        ('rcl', 'd.sarif'): sarif('clang-tidy', []),
    })
    config = {**inputs.DEFAULT_CONFIG, 'tool_order': ['ament_copyright', 'Cobra', 'cppcheck']}
    result = report.load_archive_dir(root, config)

    assert report.ordered_tools(result) == ['ament_copyright', 'Cobra', 'cppcheck', 'clang-tidy']
    header = '<th>ament_copyright</th><th>Cobra</th><th>cppcheck</th><th>clang-tidy</th>'
    assert header in report.render_html(result)


def test_only_external_links_open_in_a_new_tab(tmp_path):
    root = make_archive_dir(tmp_path, {('rcl', 'a.sarif'): sarif('cppcheck', [])})
    result = report.load_archive_dir(root)
    report.add_known_issues(result, {'finding': [], 'gap': [
        {'title': 'gap', 'url': 'https://example.com/gap'}]})

    page = report.render_html(result)

    assert '<a target="_blank" rel="noopener noreferrer" href="https://example.com/gap">' in page
    assert '<a href="https://' not in page


def _tar(path, members):
    with tarfile.open(path, 'w:bz2') as tar:
        for member, data in members:
            tar.addfile(member, io.BytesIO(data) if data is not None else None)
    return str(path)


def test_archives_over_budget_or_with_links_are_rejected_before_extraction(tmp_path, monkeypatch):
    monkeypatch.setattr(reader, 'MAX_MEMBERS', 2)
    files = []
    for name in ('a', 'b', 'c'):
        info = tarfile.TarInfo(name)
        info.size = 1
        files.append((info, b'x'))
    with pytest.raises(ValueError, match='more than 2 members'):
        report.load_archive(_tar(tmp_path / 'many.tar.bz2', files))

    link = tarfile.TarInfo('build')
    link.type = tarfile.SYMTYPE
    link.linkname = '/etc'
    with pytest.raises(ValueError, match='not a regular file or directory'):
        report.load_archive(_tar(tmp_path / 'link.tar.bz2', [(link, None)]))

    monkeypatch.setattr(reader, 'MAX_UNPACKED_BYTES', 10)
    big = tarfile.TarInfo('timestamp')
    big.size = 11
    with pytest.raises(ValueError, match='unpacks to more than 10 bytes'):
        report.load_archive(_tar(tmp_path / 'big.tar.bz2', [(big, b'x' * 11)]))


def test_oversized_sarif_in_a_directory_is_not_parsed(tmp_path, monkeypatch):
    monkeypatch.setattr(reader, 'MAX_SARIF_BYTES', 10)
    root = make_archive_dir(tmp_path, {('rcl', 'cobra.sarif'): sarif('Cobra', ['R0'])})

    result = report.load_archive_dir(root)

    assert result['unparsed_sarif'] == ['build/rcl/test_results/rcl/cobra.sarif']


def test_a_tool_that_stops_running_makes_the_summary_red(tmp_path):
    root = make_archive_dir(tmp_path, {('rcl', 'cppcheck.sarif'): sarif('cppcheck', [])})
    result = report.load_archive_dir(root)
    report.add_deltas(result, {'version': report.REPORT_VERSION, 'timestamp': 'x', 'packages': {
        'rcl': {'cppcheck': {'results': 0}, 'Cobra': {'results': 100}},
        'gone': {'cpplint': {'results': 3}}}})

    summary = report.summarize(result)

    assert result['missing'] == [['gone', 'cpplint'], ['rcl', 'Cobra']]
    assert summary['status'] == 'red'
    check = {c['name']: c for c in summary['checks']}['Coverage since the previous archive']
    assert check['detail'] == '2 package and tools lost: cpplint on gone, Cobra on rcl'


def test_write_report_puts_every_result_in_package_files(tmp_path):
    root = make_archive_dir(tmp_path / 'archive', {
        ('rcl', 'cppcheck.sarif'): sarif('cppcheck', ['nullPointer'] * 8),
    })
    out = tmp_path / 'out'

    report.write_report(report.load_archive_dir(root), str(out))

    results = json.loads((out / 'packages' / 'rcl.json').read_text())
    assert len(results['results']['cppcheck']['nullPointer']) == 8
    assert results['added'] == results['removed'] == []
    summary = json.loads((out / 'report.json').read_text())
    assert 'items' not in summary['packages']['rcl']['cppcheck']
    assert summary['summary']['status'] == 'amber'
    page = (out / 'index.html').read_text()
    assert '<body data-results="packages/" class="">' in page
    assert '<ul class="results" data-tool="cppcheck" data-rule="nullPointer">' in page


def test_package_names_that_cannot_be_file_names_are_not_parsed(tmp_path):
    root = make_archive_dir(tmp_path, {('-rcl', 'cppcheck.sarif'): sarif('cppcheck', [])})

    result = report.load_archive_dir(root)

    assert result['packages'] == {}
    assert result['unparsed_sarif'] == ['build/-rcl/test_results/-rcl/cppcheck.sarif']


def test_changes_list_new_and_gone_results_against_the_previous_run(tmp_path):
    def run(name, results):
        data = json.loads(sarif('cppcheck', [rule for rule, _ in results]))
        for item, (_, uri) in zip(data['runs'][0]['results'], results):
            item['locations'][0]['physicalLocation']['artifactLocation']['uri'] = uri
        return make_archive_dir(tmp_path / name, {('rcl', 'cppcheck.sarif'): json.dumps(data)})

    before = run('before', [('nullPointer', 'a.c'), ('nullPointer', 'a.c'), ('leak', 'b.c')])
    previous = tmp_path / 'previous'
    report.main([str(before), '-o', str(previous)])
    now = run('now', [('nullPointer', 'a.c'), ('leak', 'c.c'), ('missingReturn', 'a.c')])
    out = tmp_path / 'out'

    report.main([str(now), '-o', str(out), '--previous', str(previous / 'report.json')])

    data = json.loads((out / 'packages' / 'rcl.json').read_text())
    assert [(r['rule'], r['path']) for r in data['added']] == [
        ('leak', 'c.c'), ('missingReturn', 'a.c')]
    assert [(r['rule'], r['path']) for r in data['removed']] == [
        ('leak', 'b.c'), ('nullPointer', 'a.c')]
    written = json.loads((out / 'report.json').read_text())
    assert written['changes'] == {'rcl': {'added': 2, 'removed': 2}}
    assert 'change_items' not in written
    check = {c['name']: c for c in written['summary']['checks']}[
        'New results since the previous archive']
    assert check == {'name': 'New results since the previous archive', 'status': 'amber',
                     'detail': '2 new and 2 gone, new results in 1 package'}
    assert written['summary']['totals'] == {
        'findings': 3, 'config_errors': 0, 'packages_analyzed': 1, 'tools': 1, 'new': 2,
        'gone': 2, 'categories': {'findings': 3, 'setup': 0}}
    page = (out / 'index.html').read_text()
    assert 'Since the previous archive: 2 new, 2 gone' in page
    assert '<ul class="changes" data-kind="added">' in page
    assert 'aria-controls="pkg-rcl">rcl</button> <small class="new">2 new</small></th>' in page


def _report_dir(tmp_path, name, packages, previous=None):
    """Run the report on packages {name: [(tool, rule, path)]} and return its output dir."""
    files = {}
    for package, results in packages.items():
        data = json.loads(sarif('cppcheck', [rule for _, rule, _ in results]))
        for item, (_, _, path) in zip(data['runs'][0]['results'], results):
            item['locations'][0]['physicalLocation']['artifactLocation']['uri'] = path
        files[(package, 'cppcheck.sarif')] = json.dumps(data)
    root = make_archive_dir(tmp_path / f'{name}-archive', files)
    out = tmp_path / name
    args = [str(root), '-o', str(out)]
    if previous:
        args += ['--previous', str(previous / 'report.json')]
    report.main(args)
    return out


def test_a_package_that_was_clean_and_now_has_a_finding_is_new(tmp_path):
    before = _report_dir(tmp_path, 'before', {'clean': [], 'other': []})
    out = _report_dir(tmp_path, 'now', {'clean': [('cppcheck', 'nullPointer', 'a.c')],
                                        'other': []}, before)

    written = json.loads((out / 'report.json').read_text())
    assert written['changes']['clean'] == {'added': 1, 'removed': 0}
    check = {c['name']: c for c in written['summary']['checks']}[
        'New results since the previous archive']
    assert check['status'] == 'amber'
    assert '<small class="new">1 new</small>' in (out / 'index.html').read_text()


def test_a_package_whose_last_finding_went_still_shows_what_went(tmp_path):
    before = _report_dir(tmp_path, 'before', {'fixed': [('cppcheck', 'leak', 'a.c')]})
    out = _report_dir(tmp_path, 'now', {'fixed': []}, before)

    data = json.loads((out / 'packages' / 'fixed.json').read_text())
    assert [r['rule'] for r in data['removed']] == ['leak']
    page = (out / 'index.html').read_text()
    assert 'aria-controls="pkg-fixed"' in page
    assert 'Since the previous archive: 0 new, 1 gone' in page


def test_results_of_a_tool_that_stopped_running_are_not_counted_as_gone(tmp_path):
    before = _report_dir(tmp_path, 'before', {'rcl': [('cppcheck', 'leak', 'a.c')]})
    root = make_archive_dir(tmp_path / 'now-archive', {
        ('rcl', 'cpplint.sarif'): sarif('cpplint', [])})
    out = tmp_path / 'now'

    report.main([str(root), '-o', str(out), '--previous', str(before / 'report.json')])

    written = json.loads((out / 'report.json').read_text())
    assert written['missing'] == [['rcl', 'cppcheck']]
    assert written['changes']['rcl'] == {'added': 0, 'removed': 0}
    assert written['summary']['status'] == 'red'


def test_a_malformed_earlier_package_file_is_not_compared(tmp_path):
    before = _report_dir(tmp_path, 'before', {'rcl': [('cppcheck', 'leak', 'a.c')]})
    (before / 'packages' / 'rcl.json').write_text(
        json.dumps({'results': {'cppcheck': {'leak': [{'path': ['a.c'], 'line': 1,
                                                       'message': 'x', 'link': None}]}}}))

    out = _report_dir(tmp_path, 'now', {'rcl': [('cppcheck', 'leak', 'a.c')]}, before)

    written = json.loads((out / 'report.json').read_text())
    assert written['not_compared'] == ['rcl']
    check = {c['name']: c for c in written['summary']['checks']}[
        'New results since the previous archive']
    assert check['detail'].endswith('; 1 package not compared')


def test_every_run_and_every_identical_result_is_kept(tmp_path):
    data = json.loads(sarif('cppcheck', ['leak', 'leak']))
    for item in data['runs'][0]['results']:
        item['locations'][0]['physicalLocation']['region'] = {'startLine': 1}
    data['runs'].append(json.loads(sarif('cpplint', ['whitespace/tab']))['runs'][0])
    root = make_archive_dir(tmp_path, {('rcl', 'lint.sarif'): json.dumps(data)})

    result = report.load_archive_dir(root)

    assert result['packages']['rcl']['cppcheck']['rules'] == {'leak': 2}
    assert result['packages']['rcl']['cpplint']['rules'] == {'whitespace/tab': 1}


def test_result_budgets_apply_before_results_are_built(tmp_path, monkeypatch):
    monkeypatch.setattr(reader, 'MAX_RESULTS_PER_FILE', 2)
    monkeypatch.setattr(reader, '_read_result', None)  # building a result would fail
    root = make_archive_dir(tmp_path / 'one', {
        ('rcl', 'a.sarif'): sarif('cppcheck', ['x', 'y', 'z'])})
    assert report.load_archive_dir(root)['unparsed_sarif'] == [
        'build/rcl/test_results/rcl/a.sarif']

    monkeypatch.undo()
    monkeypatch.setattr(reader, 'MAX_RESULTS', 3)
    root = make_archive_dir(tmp_path / 'many', {
        ('rcl', 'a.sarif'): sarif('cppcheck', ['x', 'y']),
        ('rcutils', 'a.sarif'): sarif('cppcheck', ['x', 'y'])})
    with pytest.raises(ValueError, match='more than 3 results'):
        report.load_archive_dir(root)


def test_writing_again_removes_package_files_from_before(tmp_path):
    out = _report_dir(tmp_path, 'out', {'old': []})
    root = make_archive_dir(tmp_path / 'new-archive', {('new', 'a.sarif'): sarif('cppcheck', [])})

    report.main([str(root), '-o', str(out)])

    assert sorted(p.name for p in (out / 'packages').iterdir()) == ['new.json']


CATEGORIES = """
categories = [
  { id = "defect", label = "Likely defect" },
  { id = "formatting", label = "Formatting", hidden = true },
  { id = "setup", label = "Analyzer setup", setup = true },
  { id = "other", label = "Other" },
]
category_rules = [
  { tool = "cppcheck", rule = "nullPointer", category = "defect" },
  { tool = "cpplint", rule = "whitespace/*", category = "formatting" },
  { tool = "cppcheck", rule = "misra-config", category = "setup" },
]
default_category = "other"
"""


def test_results_are_counted_by_category_and_hidden_ones_left_out_of_cells(tmp_path):
    config_path = tmp_path / 'config.toml'
    config_path.write_text(CATEGORIES)
    config = inputs.load_config(str(config_path))
    root = make_archive_dir(tmp_path / 'archive', {
        ('rcl', 'cppcheck.sarif'): sarif('cppcheck', ['nullPointer', 'misra-config']),
        ('rcl', 'cpplint.sarif'): sarif('cpplint', ['whitespace/tab', 'whitespace/comma',
                                                    'build/include']),
    })
    result = report.load_archive_dir(root, config)

    assert result['packages']['rcl']['cpplint']['categories'] == {'formatting': 2, 'other': 1}
    assert report.totals(result)['categories'] == {
        'defect': 1, 'formatting': 2, 'setup': 1, 'other': 1}
    page = report.render_html(result)
    assert '<body data-results="packages/" class="hide-formatting">' in page
    assert ('<span class="label">1 finding</span><small class="hidden-note"> (2 hidden)'
            '</small>') in page
    assert ('<input type="checkbox" class="category" data-category="formatting" '
            'aria-label="Show Formatting">') in page
    assert '<div class="rule" data-category="formatting">' in page
