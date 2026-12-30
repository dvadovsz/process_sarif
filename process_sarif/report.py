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
import re
import tarfile
import tempfile

from . import findings as details
from . import inputs
from .sarif import SarifFile

REPORT_VERSION = 2

# Budgets for an untrusted archive, about ten times the largest Space ROS archive seen so far
# (1,596 members, 18 MB unpacked, a 561 KB SARIF file with 805 results).
MAX_MEMBERS = 20_000
MAX_UNPACKED_BYTES = 256 * 2**20
MAX_SARIF_BYTES = 32 * 2**20
MAX_RESULTS_PER_FILE = 100_000
# Longer messages are cut, so one result cannot bloat the page or a prefilled issue.
MAX_MESSAGE = 1000


def check_archive(archive: tarfile.TarFile) -> None:
    """Reject an archive over budget, or with anything but regular files and directories."""
    members = archive.getmembers()
    if len(members) > MAX_MEMBERS:
        raise ValueError(f'archive has {len(members)} members, more than {MAX_MEMBERS}')
    unpacked = 0
    for member in members:
        if not (member.isfile() or member.isdir()):
            raise ValueError(f'archive member {member.name} is not a regular file or directory')
        if member.name.endswith('.sarif') and member.size > MAX_SARIF_BYTES:
            raise ValueError(
                f'archive member {member.name} is larger than {MAX_SARIF_BYTES} bytes')
        unpacked += member.size
    if unpacked > MAX_UNPACKED_BYTES:
        raise ValueError(f'archive unpacks to {unpacked} bytes, more than {MAX_UNPACKED_BYTES}')


def load_archive(path: str, config: dict = inputs.DEFAULT_CONFIG) -> dict:
    """Return the report dict for a build results archive, extracted or as .tar.bz2."""
    if os.path.isdir(path):
        return load_archive_dir(pathlib.Path(path), config)
    with tempfile.TemporaryDirectory() as tmp, tarfile.open(path, 'r:bz2') as archive:
        check_archive(archive)
        archive.extractall(tmp, filter='data')
        return load_archive_dir(pathlib.Path(tmp), config)


def load_archive_dir(root: pathlib.Path, config: dict = inputs.DEFAULT_CONFIG) -> dict:
    """Return the report dict for an extracted build results archive."""
    # Read the raw SARIF under build/, not the deduplicated copy under processed/: the processed
    # files can carry artifact indexes that no longer resolve (space-ros/process_sarif#15).
    results_dir = root / 'build'
    report = {
        'version': REPORT_VERSION,
        'config': config,
        'timestamp': _read(root / 'timestamp'),
        'test_command': _read(root / 'colcon-test-cmd'),
        'tools': [],
        'tool_info': {},
        'packages': {},
        'unparsed_sarif': [],
        'repos': details.parse_repos(_read(root / 'vcs-export-exact.repos')),
        'known_issues': {'findings': [], 'gaps': []},
        'rule_docs': [],
    }
    tools = set()
    for sarif_path in sorted(results_dir.glob('*/test_results/*/*.sarif')):
        package = sarif_path.relative_to(results_dir).parts[0]
        relative = str(sarif_path.relative_to(root))
        if not details.PACKAGE_NAME.fullmatch(package):
            report['unparsed_sarif'].append(relative)
            continue
        entry = report['packages'].setdefault(package, {})
        if sarif_path.stat().st_size == 0:
            continue
        try:
            tool, info, results = _read_sarif(sarif_path)
        except Exception:  # the parser has no defined error set for malformed input
            report['unparsed_sarif'].append(relative)
            continue
        tools.add(tool)
        if info:
            report['tool_info'][tool] = info
        counts = entry.setdefault(
            tool, {'results': 0, 'levels': Counter(), 'rules': Counter(), 'items': {}})
        for rule, level, result in results:
            counts['results'] += 1
            counts['levels'][level] += 1
            counts['rules'][rule] += 1
            counts['items'].setdefault(rule, []).append(result)
    for entry in report['packages'].values():
        for counts in entry.values():
            counts['levels'] = dict(counts['levels'])
            counts['rules'] = dict(counts['rules'].most_common())
    report['tools'] = sorted(tools)
    details.add_links(report)
    return report


def _read_sarif(path: pathlib.Path) -> tuple:
    """Return (tool, https information URI or None, [(rule, level, result)]) for one file.

    Every value taken from the file is checked here, so malformed input fails this file only.
    """
    if path.stat().st_size > MAX_SARIF_BYTES:
        raise ValueError(f'{path} is larger than {MAX_SARIF_BYTES} bytes')
    sarif = SarifFile.from_path(str(path), verbose=False)
    if sarif is None or sarif.tool is None or not isinstance(sarif.tool.name, str):
        raise ValueError(f'{path} has no tool')
    if len(sarif.results) > MAX_RESULTS_PER_FILE:
        raise ValueError(f'{path} has more than {MAX_RESULTS_PER_FILE} results')
    tool = sarif.tool.name
    info = sarif.tool.informationUri
    info = info if isinstance(info, str) and info.startswith('https://') else None
    results = []
    for result in sarif.results:
        line = result.region.startLine if result.region else -1
        path_text = result.artifact.get_path() if result.artifact else ''
        results.append((rule_name(tool, result),
                        str(result.level) if result.level else 'unknown',
                        {'path': str(path_text),
                         # SARIF says startLine is an integer. Anything else is not shown.
                         'line': line if type(line) is int else -1,
                         'message': str(result.message)[:MAX_MESSAGE]}))
    return tool, info, results


def rule_name(tool: str, result) -> str:
    """Return the name of the rule a result violated."""
    # Cobra numbers its SARIF rules per result (R0, R1, ...) and puts the JPL rule in the
    # message, so the message names the rule.
    if tool == 'Cobra':
        return str(result.message)
    return str(result.ruleId or result.message)


def config_rules(report: dict) -> set:
    return {(rule['tool'], rule['rule']) for rule in report['config']['config_rules']}


def config_errors(tool: str, counts: dict, rules: set) -> int:
    """Return how many of a tool's results in one package are about its own setup."""
    return sum(n for rule, n in counts['rules'].items() if (tool, rule) in rules)


def status(tool: str, counts, rules: set) -> tuple:
    """Return (css class, short label) for one tool's results in one package."""
    if counts is None:
        return 'none', 'not run'
    config = config_errors(tool, counts, rules)
    findings = counts['results'] - config
    if findings:
        return 'findings', _count(findings, 'finding')
    if config:
        return 'config', _count(config, 'config error')
    return 'clean', 'no findings'


def add_deltas(report: dict, previous: dict) -> None:
    """Record the change in each result count since the previous report, and lost coverage.

    A package and tool that had SARIF before and has none now is listed as missing, so a tool
    that stops running cannot look like an improvement.
    """
    report['previous_timestamp'] = previous.get('timestamp')
    before_packages = previous.get('packages', {})
    for package, entry in report['packages'].items():
        before = before_packages.get(package, {})
        for tool, counts in entry.items():
            if tool in before:
                counts['delta'] = counts['results'] - before[tool]['results']
    report['missing'] = sorted(
        [package, tool] for package, entry in before_packages.items() for tool in entry
        if tool not in report['packages'].get(package, {}))


def load_previous_results(previous_report: str, packages) -> dict:
    """Return {package: {tool: {rule: [results]}}} from the package files beside a report.json.

    Packages without a file are left out. A report from before these files existed has none.
    """
    directory = pathlib.Path(previous_report).parent / 'packages'
    results = {}
    for package in packages:
        path = directory / f'{package}.json'
        if details.PACKAGE_NAME.fullmatch(package) and path.is_file():
            data = json.loads(path.read_text())
            if isinstance(data, dict) and isinstance(data.get('results'), dict):
                results[package] = data['results']
    return results


def add_changes(report: dict, previous_results: dict) -> None:
    """Record, per package with earlier results, the results added and removed since then."""
    current = details.package_results(report)
    report['changes'] = {}
    report['change_items'] = {}
    for package in report['packages']:
        if package not in previous_results:
            continue
        diff = details.diff_results(current.get(package, {}), previous_results[package])
        report['change_items'][package] = diff
        report['changes'][package] = {kind: len(items) for kind, items in diff.items()}


def add_known_issues(report: dict, known: dict) -> None:
    """Record, for each tracked finding, how many matching results this archive has.

    present is None when the finding's tool produced no SARIF for its package, so the archive
    cannot say whether the finding is still there.
    """
    findings = []
    for issue in known['finding']:
        counts = report['packages'].get(issue['package'], {}).get(issue['tool'])
        present = counts['rules'].get(issue['rule'], 0) if counts else None
        findings.append({**issue, 'present': present})
    report['known_issues'] = {'findings': findings, 'gaps': known['gap']}


def summarize(report: dict) -> dict:
    """Return an overall red, amber, or green status and the checks it is worst of."""
    known = report['known_issues']
    rules = config_rules(report)
    tracked = sum(1 for issue in known['findings'] if issue['present'])
    unchecked = sum(1 for issue in known['findings'] if issue['present'] is None)
    findings = config = delta = increase = 0
    finding_packages = config_packages = 0
    for entry in report['packages'].values():
        has_findings = has_config = False
        for tool, counts in entry.items():
            css, _ = status(tool, counts, rules)
            n_config = config_errors(tool, counts, rules)
            findings += counts['results'] - n_config
            config += n_config
            delta += counts.get('delta', 0)
            increase += max(counts.get('delta', 0), 0)
            has_findings |= css == 'findings'
            has_config |= n_config > 0
        finding_packages += has_findings
        config_packages += has_config
    analyzed = sum(1 for entry in report['packages'].values() if entry)
    changes = report.get('changes', {})
    added = sum(c['added'] for c in changes.values())
    removed = sum(c['removed'] for c in changes.values())
    checks = [
        {'name': 'Analyzers run', 'status': 'green' if analyzed else 'red',
         'detail': f'{_count(len(report["tools"]), "tool")} on {_count(analyzed, "package")}'},
        {'name': 'Tracked defects', 'status': 'red' if tracked else 'green',
         'detail': f'{tracked} of {len(known["findings"])} tracked findings still present'},
        {'name': 'Tracked findings not checked', 'status': 'amber' if unchecked else 'green',
         'detail': f'{unchecked} whose tool did not run on their package'},
        {'name': 'Unparseable SARIF', 'status': 'red' if report['unparsed_sarif'] else 'green',
         'detail': _count(len(report['unparsed_sarif']), 'file')},
        {'name': 'Findings', 'status': 'amber' if findings else 'green',
         'detail': f'{findings} in {_count(finding_packages, "package")}'},
        {'name': 'Analyzer setup', 'status': 'amber' if config else 'green',
         'detail': f'{_count(config, "config error")} in {_count(config_packages, "package")}'},
        {'name': 'Known analysis gaps', 'status': 'amber' if known['gaps'] else 'green',
         'detail': f'{len(known["gaps"])} listed'},
    ]
    if 'previous_timestamp' in report:
        missing = report['missing']
        lost = ', '.join(f'{tool} on {package}' for package, tool in missing[:5])
        checks += [
            {'name': 'Coverage since the previous archive',
             'status': 'red' if missing else 'green',
             'detail': (f'{_count(len(missing), "package and tool")} lost: {lost}'
                        + (', ...' if len(missing) > 5 else '')) if missing else 'none lost'},
        ]
        if changes:
            changed = sum(1 for c in changes.values() if c['added'])
            checks.append({'name': 'New results since the previous archive',
                           'status': 'amber' if added else 'green',
                           'detail': f'{added} new and {removed} gone, new results in '
                                     f'{_count(changed, "package")}'})
        else:
            checks.append({'name': 'Change since the previous archive',
                           'status': 'amber' if increase else 'green',
                           'detail': f'{increase} more results where counts went up, '
                                     f'{delta:+d} net across all tools'})
    order = ('green', 'amber', 'red')
    totals = {'findings': findings, 'config_errors': config, 'packages_analyzed': analyzed,
              'tools': len(report['tools'])}
    if changes:
        totals.update(new=added, gone=removed)
    return {'status': max((c['status'] for c in checks), key=order.index), 'checks': checks,
            'totals': totals}


def ordered_tools(report: dict) -> list:
    """Return the report's tools in the configured order, then any others alphabetically."""
    order = [tool for tool in report['config']['tool_order'] if tool in report['tools']]
    return order + [tool for tool in report['tools'] if tool not in order]


def tool_totals(report: dict) -> dict:
    """Return, per tool, the packages it produced SARIF for and its total result count."""
    rules = config_rules(report)
    totals = {tool: {'packages': 0, 'results': 0, 'status': Counter()}
              for tool in report['tools']}
    for entry in report['packages'].values():
        for tool in report['tools']:
            counts = entry.get(tool)
            totals[tool]['status'][status(tool, counts, rules)[0]] += 1
            if counts is not None:
                totals[tool]['packages'] += 1
                totals[tool]['results'] += counts['results']
    return totals


def render_html(report: dict) -> str:
    """Render the report as a self-contained HTML page."""
    esc = html.escape
    rules = config_rules(report)
    tools = ordered_tools(report)
    totals = tool_totals(report)
    known = report['known_issues']
    tracked = Counter()
    for issue in known['findings']:
        if issue['present']:
            tracked[(issue['package'], issue['tool'])] += 1
    tracked_by_rule = {(i['package'], i['tool'], i['rule']): i for i in known['findings']}
    detail = details.package_details(
        report, tracked_by_rule, tools, lambda tool, counts: status(tool, counts, rules),
        lambda tool, rule: (tool, rule) in rules)
    rows = []
    for package, entry in sorted(report['packages'].items()):
        cells = []
        for tool in tools:
            counts = entry.get(tool)
            css, label = status(tool, counts, rules)
            if counts is None:
                cells.append(f'<td class="{css}">{label}</td>')
                continue
            delta = counts.get('delta')
            delta_txt = '' if not delta else f' <small>({delta:+d})</small>'
            top = ', '.join(f'{esc(rule)}: {n}' for rule, n in list(counts['rules'].items())[:5])
            if tracked[(package, tool)]:
                css, label = 'tracked', f'{label}, {tracked[(package, tool)]} tracked'
            cells.append(f'<td class="{css}" title="{top}">{label}{delta_txt}</td>')
        name = esc(package)
        if package not in detail:
            rows.append(f'<tr><th>{name}</th>{"".join(cells)}</tr>')
            continue
        new = report.get('changes', {}).get(package, {}).get('added')
        marker = f' <small class="new">{new} new</small>' if new else ''
        rows.append(
            f'<tr><th><button type="button" class="toggle" aria-expanded="false" '
            f'aria-controls="pkg-{name}">{name}</button>{marker}</th>{"".join(cells)}</tr>\n'
            f'<tr class="detail" id="pkg-{name}" data-package="{name}" hidden>'
            f'<td colspan="{len(tools) + 1}">'
            f'{detail[package]}</td></tr>')
    summary = ''.join(
        f'<tr><th>{esc(tool)}</th><td>{t["packages"]}</td><td>{t["results"]}</td>'
        + ''.join(f'<td class="{css}">{t["status"][css]}</td>'
                  for css in ('clean', 'findings', 'config', 'none'))
        + '</tr>'
        for tool, t in ((tool, totals[tool]) for tool in tools))
    unparsed = ''.join(f'<li>{esc(p)}</li>' for p in report['unparsed_sarif'])
    summary_info = summarize(report)
    title = esc(report['config']['title'])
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
    links = report.get('links', {})
    known_file = 'the known issues file'
    if links.get('known_issues'):
        known_file = f'<a href="{esc(links["known_issues"])}">{known_file}</a>'
    rerun = 'regenerate the report'
    if links.get('rerun'):
        rerun = f'<a href="{esc(links["rerun"])}">regenerate the report</a>'
    instructions = f"""<p>Opening a package lists every rule that reported in it, what the rule
means, every result linked to its line at the exact commit analyzed where the source is known, and
what to do about it. To track a finding:</p>
<ol>
<li>Use <em>Search existing issues</em> to check whether it is already reported.</li>
<li>If it is not, use <em>file an issue</em>. It opens a new issue in the package's repository
with the rule, the count, and the first results filled in. Config errors, and packages whose
repository the archive does not show, go to <a href="{esc(report['config']['fallback_issues'])}">
{esc(report['config']['fallback_issues'])}</a> instead.</li>
<li>Copy the <em>Known issues entry</em> into {known_file} and replace
<code>&lt;the issue URL&gt;</code> with the new issue's URL.</li>
<li>Commit the change and {rerun}. The finding is then marked
<span class="tracked">tracked</span> and turns the status red until a later archive no longer
has it.</li>
</ol>"""
    header = ''.join(f'<th>{esc(tool)}</th>' for tool in tools)
    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{title}</title>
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
div.rule {{ margin-left: 1.5em; }}
details.tool > summary, details.changes > summary {{ font-weight: bold; cursor: pointer; }}
span.new, small.new {{ background: #cfe2f3; }}
tr.detail > td {{ text-align: left; background: #fafafa; }}
button.toggle {{ background: none; border: none; padding: 0; font: inherit; font-weight: bold;
  cursor: pointer; color: #1155cc; text-align: left; }}
button.toggle::before {{ content: "\\25B8\\00a0"; }}
button.toggle[aria-expanded="true"]::before {{ content: "\\25BE\\00a0"; }}
details {{ margin: 0.3em 0; }}
</style>
</head>
<body data-results="packages/">
<h1>{title}</h1>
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
<p>Click a package name to open its findings in place. <small class="new">N new</small> marks a
package with results that the previous archive did not have. Each cell is one tool on one package:
<span class="clean">no findings</span>,
<span class="findings">findings</span> in the code,
<span class="config">config errors</span> when the tool reported only problems with its own setup,
<span class="tracked">tracked</span> when a finding with an open issue is still present,
or <span class="none">not run</span> when there is no parseable SARIF from that tool.
The change in result count since the previous archive is in parentheses.
Hover a cell for its most frequent rules.</p>
<details>
<summary>How to track a finding</summary>
{instructions}
</details>
<p><button type="button" id="expand-all">Open all</button>
<button type="button" id="collapse-all">Close all</button></p>
<table>
<tr><th>Package</th>{header}</tr>
{''.join(rows)}
</table>
<h2>SARIF that could not be parsed</h2>
<ul>{unparsed or '<li>none</li>'}</ul>
<script>
// Each package's results are in packages/<name>.json, fetched the first time it is opened.
const loaded = new Set();
function resultItem(result) {{
  const li = document.createElement('li');
  const where = result.line > 0 ? result.path + ':' + result.line : result.path;
  let label = document.createElement('span');
  if (typeof result.link === 'string' && result.link.startsWith('https://')) {{
    label = document.createElement('a');
    label.href = result.link;
    label.target = '_blank';
    label.rel = 'noopener noreferrer';
  }}
  label.textContent = where;
  li.append(label, ': ' + result.message);
  return li;
}}
function changeItem(result) {{
  const li = resultItem(result);
  li.prepend(result.tool + ' ' + result.rule + ': ');
  return li;
}}
function loadResults(row) {{
  if (loaded.has(row.id)) return;
  loaded.add(row.id);
  const lists = row.querySelectorAll('ul.results');
  const changes = row.querySelectorAll('ul.changes');
  fetch(document.body.dataset.results + encodeURIComponent(row.dataset.package) + '.json')
    .then(response => {{
      if (!response.ok) throw new Error(response.status);
      return response.json();
    }})
    .then(data => {{
      lists.forEach(list => list.replaceChildren(
        ...((data.results[list.dataset.tool] || {{}})[list.dataset.rule] || []).map(resultItem)));
      changes.forEach(list => list.replaceChildren(
        ...(data[list.dataset.kind] || []).map(changeItem)));
    }})
    .catch(() => {{
      loaded.delete(row.id);
      [...lists, ...changes].forEach(list => {{ list.firstElementChild.textContent =
        'The results could not be loaded. Use the JSON link above.'; }});
    }});
}}
function setOpen(button, open) {{
  const row = document.getElementById(button.getAttribute('aria-controls'));
  row.hidden = !open;
  button.setAttribute('aria-expanded', open);
  if (open) loadResults(row);
}}
const toggles = document.querySelectorAll('button.toggle');
toggles.forEach(b => b.addEventListener('click',
  () => setOpen(b, b.getAttribute('aria-expanded') !== 'true')));
document.getElementById('expand-all').onclick = () => toggles.forEach(b => setOpen(b, true));
document.getElementById('collapse-all').onclick = () => toggles.forEach(b => setOpen(b, false));
</script>
<noscript><style>tr.detail {{ display: table-row; }} #expand-all, #collapse-all {{
  display: none; }}</style></noscript>
</body>
</html>
"""
    # External links open in a new tab, so the report stays open.
    new_tab = r'<a target="_blank" rel="noopener noreferrer" href="\1'
    return re.sub(r'<a href="(https?://)', new_tab, page)


def _count(n: int, noun: str) -> str:
    return f'{n} {noun}' + ('s' if n != 1 else '')


def _read(path: pathlib.Path):
    return path.read_text().strip() if path.is_file() else None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', help='build results archive (.tar.bz2) or extracted directory')
    parser.add_argument('-o', '--output', default='report', help='output directory')
    parser.add_argument('--config', help='TOML file overriding the title, paths, and tool order')
    parser.add_argument('--previous', help='report.json from an earlier archive, for deltas')
    parser.add_argument('--known-issues', help='TOML file of tracked findings and analysis gaps')
    parser.add_argument('--rule-docs', help='TOML file of [[rule]] descriptions and links')
    parser.add_argument('--report-url', help='public URL of this report, quoted in new issues')
    parser.add_argument('--known-issues-url', help='where to edit the known issues file')
    parser.add_argument('--rerun-url', help='where to regenerate the report')
    args = parser.parse_args(argv)

    config = inputs.load_config(args.config) if args.config else inputs.DEFAULT_CONFIG
    report = load_archive(args.archive, config)
    if args.previous:
        with open(args.previous) as f:
            add_deltas(report, json.load(f))
        previous_results = load_previous_results(args.previous, report['packages'])
        if previous_results:
            add_changes(report, previous_results)
    if args.known_issues:
        add_known_issues(report, inputs.load_tables(args.known_issues, ('finding', 'gap')))
    if args.rule_docs:
        report['rule_docs'] = inputs.load_tables(args.rule_docs, ('rule',))['rule']
    report['report_url'] = args.report_url
    report['links'] = {'known_issues': args.known_issues_url, 'rerun': args.rerun_url}
    write_report(report, args.output)


def write_report(report: dict, output: str) -> None:
    """Write index.html, report.json, and packages/<name>.json with every result."""
    os.makedirs(os.path.join(output, 'packages'), exist_ok=True)
    changes = report.get('change_items', {})
    for package, results in details.package_results(report).items():
        data = {'results': results, **changes.get(package, {'added': [], 'removed': []})}
        with open(os.path.join(output, 'packages', f'{package}.json'), 'w',
                  encoding='utf-8') as f:
            json.dump(data, f, separators=(',', ':'), sort_keys=True)
    with open(os.path.join(output, 'index.html'), 'w', encoding='utf-8') as f:
        f.write(render_html(report))
    # report.json has the counts and the summary. The results are in the package files.
    kept = {key: value for key, value in report.items() if key != 'change_items'}
    summary = {**kept, 'summary': summarize(report), 'packages': {
        package: {tool: {k: v for k, v in counts.items() if k != 'items'}
                  for tool, counts in entry.items()}
        for package, entry in report['packages'].items()}}
    with open(os.path.join(output, 'report.json'), 'w', encoding='utf-8') as f:
        json.dump(summary, f, indent=2, sort_keys=True)


if __name__ == '__main__':
    main()
