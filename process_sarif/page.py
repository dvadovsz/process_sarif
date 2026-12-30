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

"""The report's HTML page. Every value from the archive or the TOML files is escaped."""

from collections import Counter
import html
import re

from . import findings as details

esc = html.escape

# Colors follow the system's light or dark setting.
STYLE = """
:root {
  color-scheme: light dark;
  --fg: #000; --bg: #fff; --border: #ccc; --muted: #666; --link: #1155cc; --detail: #fafafa;
  --clean: #d9ead3; --findings: #fce5cd; --config: #fff2cc; --none: #eeeeee; --red: #f4cccc;
  --new: #cfe2f3;
}
@media (prefers-color-scheme: dark) {
  :root {
    --fg: #ddd; --bg: #1e1e1e; --border: #444; --muted: #aaa; --link: #8ab4f8; --detail: #262626;
    --clean: #274e13; --findings: #783f04; --config: #6b5100; --none: #333; --red: #660000;
    --new: #073763;
  }
}
body { font-family: sans-serif; margin: 2em; color: var(--fg); background: var(--bg); }
a { color: var(--link); }
table { border-collapse: collapse; margin-bottom: 2em; }
th, td { border: 1px solid var(--border); padding: 0.3em 0.6em; text-align: right; }
th { text-align: left; }
td.clean, span.clean, .green { background: var(--clean); }
td.tracked, span.tracked, .red { background: var(--red); }
.amber { background: var(--findings); }
p.banner { font-size: 1.3em; padding: 0.4em 0.8em; display: inline-block; }
td.findings, span.findings { background: var(--findings); }
td.config, span.config { background: var(--config); }
td.none, span.none { background: var(--none); color: var(--muted); }
span { padding: 0 0.3em; }
div.rule { margin-left: 1.5em; }
details.tool > summary, details.changes > summary { font-weight: bold; cursor: pointer; }
span.new, small.new { background: var(--new); }
tr.detail > td { text-align: left; background: var(--detail); }
button.toggle { background: none; border: none; padding: 0; font: inherit; font-weight: bold;
  cursor: pointer; color: var(--link); text-align: left; }
button.toggle::before { content: "\\25B8\\00a0"; }
button.toggle[aria-expanded="true"]::before { content: "\\25BE\\00a0"; }
details { margin: 0.3em 0; }
"""

# Each package's results are in packages/<name>.json, fetched the first time it is opened.
# Results are added with textContent, never as HTML.
SCRIPT = """
const loaded = new Set();
function own(object, key) {
  return object && Object.hasOwn(object, key) ? object[key] : undefined;
}
function resultItem(result) {
  const li = document.createElement('li');
  const where = result.line > 0 ? result.path + ':' + result.line : result.path;
  let label = document.createElement('span');
  if (typeof result.link === 'string' && result.link.startsWith('https://')) {
    label = document.createElement('a');
    label.href = result.link;
    label.target = '_blank';
    label.rel = 'noopener noreferrer';
  }
  label.textContent = where;
  li.append(label, ': ' + result.message);
  return li;
}
function changeItem(result) {
  const li = resultItem(result);
  li.prepend(result.tool + ' ' + result.rule + ': ');
  return li;
}
function fill(list, items, render) {
  list.replaceChildren(...(Array.isArray(items) ? items : []).map(render));
}
function showError(list) {
  const li = document.createElement('li');
  li.textContent = 'The results could not be loaded. Use the JSON link above.';
  list.replaceChildren(li);
}
function loadResults(row) {
  if (loaded.has(row.id)) return;
  loaded.add(row.id);
  const lists = row.querySelectorAll('ul.results');
  const changes = row.querySelectorAll('ul.changes');
  fetch(document.body.dataset.results + encodeURIComponent(row.dataset.package) + '.json')
    .then(response => {
      if (!response.ok) throw new Error(response.status);
      return response.json();
    })
    .then(data => {
      lists.forEach(list => fill(
        list, own(own(own(data, 'results'), list.dataset.tool), list.dataset.rule), resultItem));
      changes.forEach(list => fill(list, own(data, list.dataset.kind), changeItem));
    })
    .catch(() => {
      loaded.delete(row.id);
      [...lists, ...changes].forEach(showError);
    });
}
function setOpen(button, open) {
  const row = document.getElementById(button.getAttribute('aria-controls'));
  row.hidden = !open;
  button.setAttribute('aria-expanded', open);
  if (open) loadResults(row);
}
const toggles = document.querySelectorAll('button.toggle');
toggles.forEach(b => b.addEventListener('click',
  () => setOpen(b, b.getAttribute('aria-expanded') !== 'true')));
document.getElementById('expand-all').onclick = () => toggles.forEach(b => setOpen(b, true));
document.getElementById('collapse-all').onclick = () => toggles.forEach(b => setOpen(b, false));
"""

LEGEND = """<p>Click a package name to open its findings in place.
<small class="new">N new</small> marks a package with results that the previous archive did not
have. Each cell is one tool on one package: <span class="clean">no findings</span>,
<span class="findings">findings</span> in the code,
<span class="config">config errors</span> when the tool reported only problems with its own setup,
<span class="tracked">tracked</span> when a finding with an open issue is still present,
or <span class="none">not run</span> when there is no parseable SARIF from that tool.
A non-zero change in result count since the previous archive is in parentheses.
Hover a cell for its most frequent rules.</p>"""


def render(report: dict, summary: dict, tools: list, totals: dict) -> str:
    """Return the report's HTML page."""
    known = report['known_issues']
    title = esc(report['config']['title'])
    status = summary['status']
    checks = ''.join(
        f'<tr><th>{esc(c["name"])}</th><td class="{c["status"]}">{c["status"]}</td>'
        f'<td>{esc(c["detail"])}</td></tr>' for c in summary['checks'])
    unparsed = ''.join(f'<li>{esc(p)}</li>' for p in report['unparsed_sarif'])
    header = ''.join(f'<th>{esc(tool)}</th>' for tool in tools)
    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{title}</title>
<style>{STYLE}</style>
</head>
<body data-results="packages/">
<h1>{title}</h1>
<p class="banner {status}"><strong>Status: {status}</strong></p>
<table>
{checks}
</table>
{_known_issues(known)}
<p>Build results archive {esc(report['timestamp'] or 'with no timestamp')}.
Previous: {esc(report.get('previous_timestamp') or 'none')}.</p>
<p>Test command: <code>{esc(report['test_command'] or 'unknown')}</code></p>
<h2>By tool</h2>
<table>
<tr><th>Tool</th><th>Packages with SARIF</th><th>Results</th>
<th>No findings</th><th>Findings</th><th>Config errors only</th><th>Not run</th></tr>
{_tool_rows(tools, totals)}
</table>
<h2>By package</h2>
{LEGEND}
<details>
<summary>How to track a finding</summary>
{_instructions(report)}
</details>
<p><button type="button" id="expand-all">Open all</button>
<button type="button" id="collapse-all">Close all</button></p>
<table>
<tr><th>Package</th>{header}</tr>
{_package_rows(report, tools)}
</table>
<h2>SARIF that could not be parsed</h2>
<ul>{unparsed or '<li>none</li>'}</ul>
<script>{SCRIPT}</script>
<noscript><style>tr.detail {{ display: table-row; }}
#expand-all, #collapse-all {{ display: none; }}</style></noscript>
</body>
</html>
"""
    # External links open in a new tab, so the report stays open.
    new_tab = r'<a target="_blank" rel="noopener noreferrer" href="\1'
    return re.sub(r'<a href="(https?://)', new_tab, page)


def _tool_rows(tools: list, totals: dict) -> str:
    return ''.join(
        f'<tr><th>{esc(tool)}</th><td>{totals[tool]["packages"]}</td>'
        f'<td>{totals[tool]["results"]}</td>'
        + ''.join(f'<td class="{css}">{totals[tool]["status"][css]}</td>'
                  for css in ('clean', 'findings', 'config', 'none'))
        + '</tr>'
        for tool in tools)


def _package_rows(report: dict, tools: list) -> str:
    rules = details.config_rules(report)
    known = report['known_issues']['findings']
    tracked = Counter((i['package'], i['tool']) for i in known if i['present'])
    detail = details.package_details(
        report, {(i['package'], i['tool'], i['rule']): i for i in known}, tools)
    changes = report.get('changes') or {}
    rows = []
    for package, entry in sorted(report['packages'].items()):
        cells = ''.join(_cell(package, tool, entry.get(tool), rules, tracked) for tool in tools)
        name = esc(package)
        if package not in detail:
            rows.append(f'<tr><th>{name}</th>{cells}</tr>')
            continue
        new = changes.get(package, {}).get('added')
        marker = f' <small class="new">{new} new</small>' if new else ''
        rows.append(
            f'<tr><th><button type="button" class="toggle" aria-expanded="false" '
            f'aria-controls="pkg-{name}">{name}</button>{marker}</th>{cells}</tr>\n'
            f'<tr class="detail" id="pkg-{name}" data-package="{name}" hidden>'
            f'<td colspan="{len(tools) + 1}">{detail[package]}</td></tr>')
    return ''.join(rows)


def _cell(package: str, tool: str, counts, rules: set, tracked: Counter) -> str:
    css, label = details.status(tool, counts, rules)
    if counts is None:
        return f'<td class="{css}">{label}</td>'
    delta = counts.get('delta')
    delta_text = f' <small>({delta:+d})</small>' if delta else ''
    top = ', '.join(f'{esc(rule)}: {n}' for rule, n in list(counts['rules'].items())[:5])
    if tracked[(package, tool)]:
        css, label = 'tracked', f'{label}, {tracked[(package, tool)]} tracked'
    return f'<td class="{css}" title="{top}">{label}{delta_text}</td>'


def _link(issue: dict) -> str:
    title = esc(issue['title'])
    return f'<a href="{esc(issue["url"])}">{title}</a>' if issue.get('url') else title


def _finding_status(issue: dict) -> tuple:
    if issue['present'] is None:
        return 'none', 'not run'
    if issue['present']:
        return 'tracked', 'present'
    return 'clean', 'not seen'


def _known_issues(known: dict) -> str:
    findings = ''.join(
        '<tr><td class="{0}">{1}</td>'.format(*_finding_status(i))
        + f'<td>{esc(i["package"])}</td><td>{esc(i["tool"])}</td><td>{esc(i["rule"])}</td>'
        f'<td>{"" if i["present"] is None else i["present"]}</td><td>{_link(i)}</td></tr>'
        for i in known['findings'])
    gaps = ''.join(f'<li>{_link(gap)}</li>' for gap in known['gaps'])
    return f"""<details>
<summary>Known issues: {len(known['findings'])} tracked findings,
{len(known['gaps'])} analysis gaps</summary>
<h3>Tracked findings</h3>
<p>Findings that already have an issue. <span class="tracked">present</span> means this archive
still has the finding, <span class="clean">not seen</span> that it does not, and
<span class="none">not run</span> that the tool produced no SARIF for that package.</p>
<table>
<tr><th>Status</th><th>Package</th><th>Tool</th><th>Rule</th><th>Results</th><th>Issue</th></tr>
{findings or '<tr><td colspan="6">none</td></tr>'}
</table>
<h3>Analysis gaps</h3>
<p>Reasons this page under-reports.</p>
<ul>{gaps or '<li>none</li>'}</ul>
</details>"""


def _instructions(report: dict) -> str:
    links = report.get('links', {})
    known_file = 'the known issues file'
    if links.get('known_issues'):
        known_file = f'<a href="{esc(links["known_issues"])}">{known_file}</a>'
    rerun = ''
    if links.get('rerun'):
        rerun = (f' If the page has not changed after a few minutes, '
                 f'<a href="{esc(links["rerun"])}">run the report again</a>.')
    fallback = esc(report['config']['fallback_issues'])
    return f"""<p>Opening a package lists every rule that reported in it, what the rule means,
every result linked to its line at the exact commit analyzed where the source is known, and what
to do about it. To track a finding:</p>
<ol>
<li>Use <em>Search existing issues</em> to check whether it is already reported.</li>
<li>If it is not, use <em>file an issue</em>. It opens a new issue in the package's repository
with the rule, the count, and the first results filled in. Config errors, and packages whose
repository the archive does not show, go to <a href="{fallback}">{fallback}</a> instead.</li>
<li>Copy the <em>Known issues entry</em> into {known_file} and replace
<code>&lt;the issue URL&gt;</code> with the new issue's URL.</li>
<li>Commit the change. When the report is regenerated, the finding is marked
<span class="tracked">tracked</span> and turns the status red until a later archive no longer
has it.{rerun}</li>
</ol>"""
