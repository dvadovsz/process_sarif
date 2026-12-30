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

import html
import json
import urllib.parse

from process_sarif import findings, report

REPOS = """repositories:
  rclcpp:
    type: git
    url: https://github.com/ros2/rclcpp.git
    version: c1144a10c533c7aefda67482a967ef2b6202c23c
  rcl:
    type: git
    url: https://gitlab.example.com/ros2/rcl.git
    version: 0123456
"""


def sarif(tool, results):
    """results: list of (rule, uri, line, message)."""
    return json.dumps({'version': '2.1.0', 'runs': [{
        'tool': {'driver': {'name': tool, 'informationUri': f'https://example.com/{tool}'}},
        'results': [{
            'ruleId': rule, 'level': 'warning', 'message': {'text': message},
            'locations': [{'physicalLocation': {
                'artifactLocation': {'uri': uri}, 'region': {'startLine': line}}}],
        } for rule, uri, line, message in results],
    }]})


def archive(root, files):
    root.mkdir(parents=True, exist_ok=True)
    (root / 'timestamp').write_text('20261228T232223Z\n')
    (root / 'vcs-export-exact.repos').write_text(REPOS)
    for (package, name), text in files.items():
        path = root / 'build' / package / 'test_results' / package / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return report.load_archive_dir(root)


def details(result, tracked=None, config_rules=(), tools=None):
    result['config'] = {**result['config'], 'category_rules': [
        {'tool': tool, 'rule': rule, 'category': 'setup'} for tool, rule in config_rules]}
    return ''.join(findings.package_details(
        result, tracked or {}, tools or result['tools']).values())


def test_parse_repos_reads_vcs_export():
    repos = findings.parse_repos(REPOS)

    assert repos['rclcpp'] == {'url': 'https://github.com/ros2/rclcpp.git',
                               'version': 'c1144a10c533c7aefda67482a967ef2b6202c23c'}
    assert findings.parse_repos(None) == {}


def test_examples_link_to_the_line_at_the_analyzed_commit(tmp_path):
    result = archive(tmp_path, {
        ('rclcpp', 'cppcheck.sarif'): sarif('cppcheck', [
            ('danglingLifetime', '/spaceros_ws/src/rclcpp/rclcpp/src/node.cpp', 88, 'dangling'),
            ('missingReturn', '/opt/ros/spaceros/include/other.hpp', 3, 'installed header'),
        ]),
        ('rclcpp', 'uncrustify.sarif'): sarif('uncrustify', [
            ('non-compliant-code-formatting', 'include/rclcpp/x.hpp', 5, 'format'),
        ]),
    })

    items = result['packages']['rclcpp']['cppcheck']['items']
    assert items['danglingLifetime'][0]['link'] == (
        'https://github.com/ros2/rclcpp/blob/c1144a10c533c7aefda67482a967ef2b6202c23c/'
        'rclcpp/src/node.cpp#L88')
    # Installed headers and paths outside the workspace are not linked.
    assert items['missingReturn'][0]['link'] is None
    relative = result['packages']['rclcpp']['uncrustify']['items']
    assert relative['non-compliant-code-formatting'][0]['link'] is None
    assert result['tool_info']['cppcheck'] == 'https://example.com/cppcheck'


def test_every_result_is_kept_and_issues_quote_the_first_few(tmp_path):
    many = [('nullPointer', '/spaceros_ws/src/rclcpp/rclcpp/a.cpp', line, 'x')
            for line in range(1, 9)]
    result = archive(tmp_path, {('rclcpp', 'cppcheck.sarif'): sarif('cppcheck', many)})

    assert len(result['packages']['rclcpp']['cppcheck']['items']['nullPointer']) == 8
    assert len(findings.package_results(result)['rclcpp']['cppcheck']['nullPointer']) == 8
    page = details(result)
    body = urllib.parse.parse_qs(html.unescape(page.split('/issues/new?')[1].split('"')[0]))
    assert body['body'][0].count('/rclcpp/a.cpp#L') == findings.ISSUE_EXAMPLES
    assert f'The first {findings.ISSUE_EXAMPLES}:' in body['body'][0]


def test_issues_go_to_the_package_repository_or_fall_back_to_space_ros(tmp_path):
    result = archive(tmp_path, {
        ('rclcpp', 'cppcheck.sarif'): sarif(
            'cppcheck', [('nullPointer', '/spaceros_ws/src/rclcpp/rclcpp/a.cpp', 1, 'x')]),
        ('rcl', 'cppcheck.sarif'): sarif(
            'cppcheck', [('nullPointer', '/spaceros_ws/src/rcl/rcl/a.c', 1, 'x')]),
        ('orphan', 'cppcheck.sarif'): sarif('cppcheck', [('nullPointer', 'a.c', 1, 'x')]),
    })

    assert findings.issues_url('rclcpp', result) == ('https://github.com/ros2/rclcpp/issues', True)
    # Not on GitHub, and not traceable at all: both fall back to the configured tracker.
    fallback = result['config']['fallback_issues']
    assert findings.issues_url('rcl', result) == (fallback, False)
    assert findings.issues_url('orphan', result) == (fallback, False)


def test_detail_explains_documented_and_undocumented_rules(tmp_path):
    result = archive(tmp_path, {('rclcpp', 'cppcheck.sarif'): sarif('cppcheck', [
        ('danglingLifetime', '/spaceros_ws/src/rclcpp/rclcpp/a.cpp', 1, 'dangling'),
        ('oddRule', '/spaceros_ws/src/rclcpp/rclcpp/b.cpp', 2, 'odd'),
    ])})
    result['rule_docs'] = [{'tool': 'cppcheck', 'rule': 'danglingLifetime',
                            'text': 'Uses a gone object.',
                            'url': 'https://cwe.mitre.org/data/definitions/562.html'}]

    page = details(result)

    cwe = 'https://cwe.mitre.org/data/definitions/562.html'
    assert f'Uses a gone object. (<a href="{cwe}">' in page
    assert 'Tool documentation: <a href="https://example.com/cppcheck">' in page
    assert 'No documentation found' not in page
    assert 'href="https://github.com/ros2/rclcpp/issues?q=is%3Aissue%20oddRule"' in page
    assert 'url = &quot;&lt;the issue URL&gt;&quot;' in page


def test_file_an_issue_link_carries_the_details(tmp_path):
    result = archive(tmp_path, {('rclcpp', 'cppcheck.sarif'): sarif('cppcheck', [
        ('nullPointer', '/spaceros_ws/src/rclcpp/rclcpp/a.cpp', 7, 'Null pointer'),
    ])})
    result['report_url'] = 'https://example.com/report/'

    page = details(result)
    href = html.unescape(page.split('href="https://github.com/ros2/rclcpp/issues/new?')[1]
                         .split('"')[0])
    query = urllib.parse.parse_qs(href)

    assert query['title'] == ['cppcheck reports nullPointer in rclcpp']
    body = query['body'][0]
    assert '`cppcheck` reports `nullPointer` 1 times in `rclcpp`' in body
    assert '/rclcpp/a.cpp#L7: Null pointer' in body
    assert 'Report: https://example.com/report/' in body


def test_config_errors_and_tracked_findings_route_correctly(tmp_path):
    result = archive(tmp_path, {('rclcpp', 'cppcheck.sarif'): sarif('cppcheck', [
        ('misra-config', '/spaceros_ws/src/rclcpp/rclcpp/a.cpp', 1, 'unknown'),
        ('nullPointer', '/spaceros_ws/src/rclcpp/rclcpp/a.cpp', 2, 'null'),
    ])})
    tracked = {('rclcpp', 'cppcheck', 'nullPointer'): {
        'title': 'Null pointer in rclcpp', 'url': 'https://github.com/ros2/rclcpp/issues/9'}}

    config_rules = {('cppcheck', 'misra-config')}
    page = details(result, tracked, config_rules)

    assert f'{result["config"]["fallback_issues"]}/new?' in page
    assert 'misra-config+in+rclcpp+%28analysis+setup%29' in page
    assert ('Tracked in <a href="https://github.com/ros2/rclcpp/issues/9">'
            'Null pointer in rclcpp</a>') in page


def test_each_tool_with_results_is_a_collapsed_group_in_tool_order(tmp_path):
    result = archive(tmp_path, {
        ('rclcpp', 'cppcheck.sarif'): sarif(
            'cppcheck', [('nullPointer', '/spaceros_ws/src/rclcpp/rclcpp/a.cpp', 1, 'x')]),
        ('rclcpp', 'copyright.sarif'): sarif(
            'ament_copyright', [('missing-copyright-notice', 'a.cpp', 1, 'x')]),
        ('rclcpp', 'cpplint.sarif'): sarif('cpplint', []),
    })

    page = details(result, tools=['ament_copyright', 'cpplint', 'cppcheck'])

    copyright_group = page.index(
        '<details class="tool"><summary><span class="findings group" data-tool="ament_copyright" '
        'data-counts="{&quot;findings&quot;: 1}">ament_copyright: '
        '<span class="label">1 finding</span></span></summary>')
    assert copyright_group < page.index('data-tool="cppcheck"')
    assert 'cpplint' not in page  # no results, so no group


def test_diff_ignores_line_moves_and_counts_repeats():
    def item(path, line, message='m'):
        return {'path': path, 'line': line, 'message': message, 'link': None}

    previous = {'cppcheck': {'x': [item('a.c', 1), item('a.c', 9)]}}
    current = {'cppcheck': {'x': [item('a.c', 5)], 'y': [item('b.c', 2)]}}

    diff = findings.diff_results(current, previous)

    assert [(r['rule'], r['path']) for r in diff['added']] == [('y', 'b.c')]
    assert [(r['rule'], r['line']) for r in diff['removed']] == [('x', 9)]
