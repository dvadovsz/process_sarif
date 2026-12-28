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
            counts['rules'][str(result.ruleId or result.message)] += 1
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
    totals = {tool: {'packages': 0, 'results': 0} for tool in report['tools']}
    for entry in report['packages'].values():
        for tool, counts in entry.items():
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
            if tool not in entry:
                cells.append('<td class="none">not run</td>')
                continue
            counts = entry[tool]
            delta = counts.get('delta')
            delta_txt = '' if not delta else f' <small>({delta:+d})</small>'
            top = ', '.join(f'{esc(rule)}: {n}' for rule, n in list(counts['rules'].items())[:5])
            cells.append(f'<td title="{top}">{counts["results"]}{delta_txt}</td>')
        rows.append(f'<tr><th>{esc(package)}</th>{"".join(cells)}</tr>')
    summary = ''.join(
        f'<tr><th>{esc(tool)}</th><td>{t["packages"]}</td><td>{t["results"]}</td></tr>'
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
td.none {{ color: #999; }}
</style>
</head>
<body>
<h1>Space ROS static analysis results</h1>
<p>Build results archive {esc(report['timestamp'] or 'with no timestamp')}.
Previous: {esc(report.get('previous_timestamp') or 'none')}.</p>
<p>Test command: <code>{esc(report['test_command'] or 'unknown')}</code></p>
<h2>By tool</h2>
<table>
<tr><th>Tool</th><th>Packages with SARIF</th><th>Results</th></tr>
{summary}
</table>
<h2>By package</h2>
<p>Result count per tool, with the change since the previous archive in brackets.
"not run" means no parseable SARIF from that tool; see the list below.</p>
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
