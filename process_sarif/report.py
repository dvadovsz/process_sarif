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

"""Summarize a build results archive as report.json and a static index.html."""

import argparse
from collections import Counter
import html
import json
import os
import pathlib
import tarfile
import tempfile
import tomllib

from .sarif import SarifFile

REPORT_VERSION = 1

# Rules that report a problem with the analyzer's own setup rather than with the code.
CONFIG_RULES = {('cppcheck', 'misra-config')}


def load_archive_dir(root: pathlib.Path) -> dict:
    """Return the report dict for an extracted build results archive."""
    # Read the raw SARIF under build/, not the deduplicated copy under processed/: the processed
    # files can carry artifact indexes that no longer resolve (space-ros/process_sarif#15).
    results_dir = root / 'build'
    packages = {}
    tools = set()
    unparsed = []
    for sarif_path in sorted(results_dir.glob('*/test_results/*/*.sarif')):
        package = sarif_path.relative_to(results_dir).parts[0]
        entry = packages.setdefault(package, {})
        if sarif_path.stat().st_size == 0:
            continue
        try:
            sarif = SarifFile.from_path(str(sarif_path), verbose=False)
        except Exception:  # the parser has no defined error set for malformed input
            sarif = None
        if sarif is None or sarif.tool is None:
            unparsed.append(str(sarif_path.relative_to(root)))
            continue
        tool = str(sarif.tool.name)
        tools.add(tool)
        counts = entry.setdefault(tool, {'results': 0, 'levels': Counter(), 'rules': Counter()})
        for result in sarif.results:
            counts['results'] += 1
            counts['levels'][str(result.level) if result.level else 'unknown'] += 1
            counts['rules'][rule_name(tool, result)] += 1
    for entry in packages.values():
        for counts in entry.values():
            counts['levels'] = dict(counts['levels'])
            counts['rules'] = dict(counts['rules'].most_common())
    return {
        'version': REPORT_VERSION,
        'timestamp': _read(root / 'timestamp'),
        'test_command': _read(root / 'colcon-test-cmd'),
        'tools': sorted(tools),
        'packages': packages,
        'unparsed_sarif': unparsed,
    }


def rule_name(tool: str, result) -> str:
    """Return the name of the rule a result violated."""
    # shortcut: Cobra numbers its SARIF rules per result (R0, R1, ...) and puts the JPL rule in
    # the message, so use the message. Drop this once ament_cobra writes real rule IDs.
    if tool == 'Cobra':
        return str(result.message)
    return str(result.ruleId or result.message)


def config_errors(tool: str, counts: dict) -> int:
    """Return how many of a tool's results in one package are about its own setup."""
    return sum(n for rule, n in counts['rules'].items() if (tool, rule) in CONFIG_RULES)


def status(tool: str, counts) -> tuple:
    """Return (css class, short label) for one tool's results in one package."""
    if counts is None:
        return 'none', 'not run'
    config = config_errors(tool, counts)
    findings = counts['results'] - config
    if findings:
        return 'findings', _count(findings, 'finding')
    if config:
        return 'config', _count(config, 'config error')
    return 'clean', 'no findings'


def load_archive(path: str) -> dict:
    """Return the report dict for a build results archive, extracted or as .tar.bz2."""
    if os.path.isdir(path):
        return load_archive_dir(pathlib.Path(path))
    with tempfile.TemporaryDirectory() as tmp, tarfile.open(path, 'r:bz2') as archive:
        archive.extractall(tmp, filter='data')
        return load_archive_dir(pathlib.Path(tmp))


def add_deltas(report: dict, previous: dict) -> None:
    """Record each package and tool's change in result count since the previous report."""
    report['previous_timestamp'] = previous.get('timestamp')
    for package, entry in report['packages'].items():
        before = previous.get('packages', {}).get(package, {})
        for tool, counts in entry.items():
            if tool in before:
                counts['delta'] = counts['results'] - before[tool]['results']


def load_known_issues(path: str) -> dict:
    """Read a TOML file of [[finding]] and [[gap]] tables, each linked to an issue."""
    with open(path, 'rb') as f:
        data = tomllib.load(f)
    required = {'finding': ('package', 'tool', 'rule', 'title', 'url'), 'gap': ('title',)}
    unknown = set(data) - set(required)
    if unknown:
        raise ValueError(f'{path}: unknown tables {", ".join(sorted(unknown))}')
    for kind, keys in required.items():
        for entry in data.get(kind, []):
            missing = [key for key in keys if key not in entry]
            if missing:
                raise ValueError(f'{path}: a [[{kind}]] entry is missing {", ".join(missing)}')
            if 'url' in entry and not entry['url'].startswith('https://'):
                raise ValueError(f'{path}: {entry["url"]} is not an https:// link')
    return {'findings': data.get('finding', []), 'gaps': data.get('gap', [])}


def add_known_issues(report: dict, known: dict) -> None:
    """Record, for each tracked finding, how many matching results this archive has.

    present is None when the finding's tool produced no SARIF for its package, so the archive
    cannot say whether the finding is still there.
    """
    findings = []
    for issue in known['findings']:
        counts = report['packages'].get(issue['package'], {}).get(issue['tool'])
        present = counts['rules'].get(issue['rule'], 0) if counts else None
        findings.append({**issue, 'present': present})
    report['known_issues'] = {'findings': findings, 'gaps': known['gaps']}


def summarize(report: dict) -> dict:
    """Return an overall red, amber, or green status and the checks it is worst of."""
    known = report.get('known_issues', {'findings': [], 'gaps': []})
    tracked = sum(1 for issue in known['findings'] if issue['present'])
    unchecked = sum(1 for issue in known['findings'] if issue['present'] is None)
    findings = config = delta = increase = 0
    finding_packages = config_packages = 0
    for entry in report['packages'].values():
        has_findings = has_config = False
        for tool, counts in entry.items():
            css, _ = status(tool, counts)
            n_config = config_errors(tool, counts)
            findings += counts['results'] - n_config
            config += n_config
            delta += counts.get('delta', 0)
            increase += max(counts.get('delta', 0), 0)
            has_findings |= css == 'findings'
            has_config |= n_config > 0
        finding_packages += has_findings
        config_packages += has_config
    analyzed = sum(1 for entry in report['packages'].values() if entry)
    checks = [
        {'name': 'Analyzers run', 'status': 'green' if analyzed else 'red',
         'detail': f'{_count(len(report["tools"]), "tool")} on {_count(analyzed, "package")}'},
        {'name': 'Tracked defects', 'status': 'red' if tracked else 'green',
         'detail': f'{tracked} of {len(known["findings"])} tracked findings still present'},
        {'name': 'Tracked findings not checked', 'status': 'amber' if unchecked else 'green',
         'detail': f'{unchecked} whose tool did not run on their package'},
        {'name': 'Unparseable SARIF', 'status': 'red' if report['unparsed_sarif'] else 'green',
         'detail': f'{len(report["unparsed_sarif"])} files'},
        {'name': 'Findings', 'status': 'amber' if findings else 'green',
         'detail': f'{findings} in {_count(finding_packages, "package")}'},
        {'name': 'Analyzer setup', 'status': 'amber' if config else 'green',
         'detail': f'{_count(config, "config error")} in {_count(config_packages, "package")}'},
        {'name': 'Known analysis gaps', 'status': 'amber' if known['gaps'] else 'green',
         'detail': f'{len(known["gaps"])} listed'},
    ]
    if 'previous_timestamp' in report:
        checks.append({'name': 'Change since the previous archive',
                       'status': 'amber' if increase else 'green',
                       'detail': f'{increase} more results where counts went up, '
                                 f'{delta:+d} net across all tools'})
    order = ('green', 'amber', 'red')
    return {'status': max((c['status'] for c in checks), key=order.index), 'checks': checks}


def tool_totals(report: dict) -> dict:
    """Return, per tool, the packages it produced SARIF for and its total result count."""
    totals = {tool: {'packages': 0, 'results': 0, 'status': Counter()}
              for tool in report['tools']}
    for entry in report['packages'].values():
        for tool in report['tools']:
            counts = entry.get(tool)
            totals[tool]['status'][status(tool, counts)[0]] += 1
            if counts is not None:
                totals[tool]['packages'] += 1
                totals[tool]['results'] += counts['results']
    return totals


def render_html(report: dict) -> str:
    """Render the report as a self-contained HTML page."""
    esc = html.escape
    tools = report['tools']
    totals = tool_totals(report)
    known = report.get('known_issues', {'findings': [], 'gaps': []})
    tracked = Counter()
    for issue in known['findings']:
        if issue['present']:
            tracked[(issue['package'], issue['tool'])] += 1
    rows = []
    for package, entry in sorted(report['packages'].items()):
        cells = []
        for tool in tools:
            counts = entry.get(tool)
            css, label = status(tool, counts)
            if counts is None:
                cells.append(f'<td class="{css}">{label}</td>')
                continue
            delta = counts.get('delta')
            delta_txt = '' if not delta else f' <small>({delta:+d})</small>'
            top = ', '.join(f'{esc(rule)}: {n}' for rule, n in list(counts['rules'].items())[:5])
            if tracked[(package, tool)]:
                css, label = 'tracked', f'{label}, {tracked[(package, tool)]} tracked'
            cells.append(f'<td class="{css}" title="{top}">{label}{delta_txt}</td>')
        rows.append(f'<tr><th>{esc(package)}</th>{"".join(cells)}</tr>')
    summary = ''.join(
        f'<tr><th>{esc(tool)}</th><td>{t["packages"]}</td><td>{t["results"]}</td>'
        + ''.join(f'<td class="{css}">{t["status"][css]}</td>'
                  for css in ('clean', 'findings', 'config', 'none'))
        + '</tr>'
        for tool, t in totals.items())
    unparsed = ''.join(f'<li>{esc(p)}</li>' for p in report['unparsed_sarif'])
    summary_info = report.get('summary') or summarize(report)
    checks = ''.join(
        f'<tr><th>{esc(c["name"])}</th><td class="{c["status"]}">{c["status"]}</td>'
        f'<td>{esc(c["detail"])}</td></tr>' for c in summary_info['checks'])

    def link(issue):
        title = esc(issue['title'])
        return f'<a href="{esc(issue["url"])}">{title}</a>' if issue.get('url') else title

    def finding_status(issue):
        if issue['present'] is None:
            return 'none', 'not run'
        return ('tracked', 'present') if issue['present'] else ('clean', 'not seen')
    known_findings = ''.join(
        '<tr><td class="{0}">{1}</td>'.format(*finding_status(i))
        + f'<td>{esc(i["package"])}</td><td>{esc(i["tool"])}</td><td>{esc(i["rule"])}</td>'
        f'<td>{"" if i["present"] is None else i["present"]}</td><td>{link(i)}</td></tr>'
        for i in known['findings'])
    known_gaps = ''.join(f'<li>{link(gap)}</li>' for gap in known['gaps'])
    header = ''.join(f'<th>{esc(tool)}</th>' for tool in tools)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Space ROS static analysis results</title>
<style>
body {{ font-family: sans-serif; margin: 2em; }}
table {{ border-collapse: collapse; margin-bottom: 2em; }}
th, td {{ border: 1px solid #ccc; padding: 0.3em 0.6em; text-align: right; }}
th {{ text-align: left; }}
td.clean, span.clean, .green {{ background: #d9ead3; }}
td.tracked, span.tracked, .red {{ background: #f4cccc; }}
.amber {{ background: #fce5cd; }}
p.banner {{ font-size: 1.3em; padding: 0.4em 0.8em; display: inline-block; }}
td.findings, span.findings {{ background: #fce5cd; }}
td.config, span.config {{ background: #fff2cc; }}
td.none, span.none {{ background: #eeeeee; color: #666; }}
span {{ padding: 0 0.3em; }}
</style>
</head>
<body>
<h1>Space ROS static analysis results</h1>
<p class="banner {summary_info['status']}"><strong>Status: {summary_info['status']}</strong></p>
<table>
{checks}
</table>
<details>
<summary>Known issues: {len(known['findings'])} tracked findings,
{len(known['gaps'])} analysis gaps</summary>
<h3>Tracked findings</h3>
<p>Findings that already have an issue. <span class="tracked">present</span> means this archive
still has the finding, <span class="clean">not seen</span> that it does not, and
<span class="none">not run</span> that the tool produced no SARIF for that package.</p>
<table>
<tr><th>Status</th><th>Package</th><th>Tool</th><th>Rule</th><th>Results</th><th>Issue</th></tr>
{known_findings or '<tr><td colspan="6">none</td></tr>'}
</table>
<h3>Analysis gaps</h3>
<p>Reasons this page under-reports.</p>
<ul>{known_gaps or '<li>none</li>'}</ul>
</details>
<p>Build results archive {esc(report['timestamp'] or 'with no timestamp')}.
Previous: {esc(report.get('previous_timestamp') or 'none')}.</p>
<p>Test command: <code>{esc(report['test_command'] or 'unknown')}</code></p>
<h2>By tool</h2>
<table>
<tr><th>Tool</th><th>Packages with SARIF</th><th>Results</th>
<th>No findings</th><th>Findings</th><th>Config errors only</th><th>Not run</th></tr>
{summary}
</table>
<h2>By package</h2>
<p>Each cell is one tool on one package: <span class="clean">no findings</span>,
<span class="findings">findings</span> in the code,
<span class="config">config errors</span> when the tool reported only problems with its own setup,
<span class="tracked">tracked</span> when a finding with an open issue is still present,
or <span class="none">not run</span> when there is no parseable SARIF from that tool
(see the list below). The change in result count since the previous archive is in brackets.
Hover a cell for its most frequent rules.</p>
<table>
<tr><th>Package</th>{header}</tr>
{''.join(rows)}
</table>
<h2>SARIF that could not be parsed</h2>
<ul>{unparsed or '<li>none</li>'}</ul>
</body>
</html>
"""


def _count(n: int, noun: str) -> str:
    return f'{n} {noun}' + ('s' if n != 1 else '')


def _read(path: pathlib.Path):
    return path.read_text().strip() if path.is_file() else None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', help='build results archive (.tar.bz2) or extracted directory')
    parser.add_argument('-o', '--output', default='report', help='output directory')
    parser.add_argument('--previous', help='report.json from an earlier archive, for deltas')
    parser.add_argument('--known-issues', help='TOML file of tracked findings and analysis gaps')
    args = parser.parse_args(argv)

    report = load_archive(args.archive)
    if args.previous:
        with open(args.previous) as f:
            add_deltas(report, json.load(f))
    if args.known_issues:
        add_known_issues(report, load_known_issues(args.known_issues))
    report['summary'] = summarize(report)
    os.makedirs(args.output, exist_ok=True)
    with open(os.path.join(args.output, 'report.json'), 'w', encoding='utf-8') as f:
        json.dump(report, f, indent=2, sort_keys=True)
    with open(os.path.join(args.output, 'index.html'), 'w', encoding='utf-8') as f:
        f.write(render_html(report))


if __name__ == '__main__':
    main()
