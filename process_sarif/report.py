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


def status(tool: str, counts) -> tuple:
    """Return (css class, short label) for one tool's results in one package."""
    if counts is None:
        return 'none', 'not run'
    config = sum(n for rule, n in counts['rules'].items() if (tool, rule) in CONFIG_RULES)
    findings = counts['results'] - config
    if findings:
        return 'findings', f'{findings} finding' + ('s' if findings != 1 else '')
    if config:
        return 'config', f'{config} config error' + ('s' if config != 1 else '')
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
            cells.append(f'<td class="{css}" title="{top}">{label}{delta_txt}</td>')
        rows.append(f'<tr><th>{esc(package)}</th>{"".join(cells)}</tr>')
    summary = ''.join(
        f'<tr><th>{esc(tool)}</th><td>{t["packages"]}</td><td>{t["results"]}</td>'
        + ''.join(f'<td class="{css}">{t["status"][css]}</td>'
                  for css in ('clean', 'findings', 'config', 'none'))
        + '</tr>'
        for tool, t in totals.items())
    unparsed = ''.join(f'<li>{esc(p)}</li>' for p in report['unparsed_sarif'])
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
td.clean, span.clean {{ background: #d9ead3; }}
td.findings, span.findings {{ background: #fce5cd; }}
td.config, span.config {{ background: #fff2cc; }}
td.none, span.none {{ background: #eeeeee; color: #666; }}
span {{ padding: 0 0.3em; }}
</style>
</head>
<body>
<h1>Space ROS static analysis results</h1>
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


def _read(path: pathlib.Path):
    return path.read_text().strip() if path.is_file() else None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', help='build results archive (.tar.bz2) or extracted directory')
    parser.add_argument('-o', '--output', default='report', help='output directory')
    parser.add_argument('--previous', help='report.json from an earlier archive, for deltas')
    args = parser.parse_args(argv)

    report = load_archive(args.archive)
    if args.previous:
        with open(args.previous) as f:
            add_deltas(report, json.load(f))
    os.makedirs(args.output, exist_ok=True)
    with open(os.path.join(args.output, 'report.json'), 'w', encoding='utf-8') as f:
        json.dump(report, f, indent=2, sort_keys=True)
    with open(os.path.join(args.output, 'index.html'), 'w', encoding='utf-8') as f:
        f.write(render_html(report))


if __name__ == '__main__':
    main()
