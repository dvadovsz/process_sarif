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

"""Source links, per-package result files, and the per-package findings detail."""

from collections import Counter
import html
import json
import re
from typing import Iterator, Optional
import urllib.parse

# Results quoted in a prefilled issue. The page itself loads every result.
ISSUE_EXAMPLES = 5
# Package names become result file names, so only these characters are allowed.
PACKAGE_NAME = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]*')


def parse_repos(text: Optional[str]) -> dict:
    """Return {workspace directory: {'url', 'version'}} from a `vcs export --exact` file."""
    repos = {}
    for name, body in re.findall(r'^  (\S+):\n((?:    .*\n?)+)', text or '', re.M):
        fields = dict(re.findall(r'^    (\w+): (\S+)', body, re.M))
        if 'url' in fields and 'version' in fields:
            repos[name] = {'url': fields['url'], 'version': fields['version']}
    return repos


def github_base(url: str) -> Optional[str]:
    """Return https://github.com/<owner>/<repo> for a GitHub clone URL, else None."""
    match = re.fullmatch(r'https://github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?/?', url)
    return f'https://github.com/{match[1]}/{match[2]}' if match else None


def iter_results(report: dict) -> Iterator[tuple]:
    """Yield (package, tool, rule, result) for every result in the report."""
    for package, entry in report['packages'].items():
        for tool, counts in entry.items():
            for rule, results in counts['items'].items():
                for result in results:
                    yield package, tool, rule, result


def locate(path: str, report: dict) -> Optional[tuple]:
    """Return (repository directory, path in the repository) for a path under the workspace.

    Only absolute workspace paths are located. Paths outside it, such as headers installed from
    another package, are not linked.
    """
    src = report['config']['workspace_src']
    if not path.startswith(src):
        return None
    rest = path[len(src):]
    for name in sorted(report['repos'], key=len, reverse=True):
        if rest.startswith(name + '/'):
            return name, rest[len(name) + 1:]
    return None


def package_repos(report: dict) -> dict:
    """Return {package: repository directory}, from the first result that locates."""
    repos = {}
    for package, _, _, result in iter_results(report):
        if package not in repos:
            found = locate(result['path'], report)
            if found:
                repos[package] = found[0]
    return repos


def source_link(path: str, line: int, report: dict) -> Optional[str]:
    """Return a link to a result's line at the exact commit that was analyzed, if one exists."""
    found = locate(path, report)
    if found is None:
        return None
    name, in_repo = found
    base = github_base(report['repos'][name]['url'])
    if base is None:
        return None
    anchor = f'#L{line}' if line > 0 else ''
    return f'{base}/blob/{report["repos"][name]["version"]}/{urllib.parse.quote(in_repo)}{anchor}'


def add_links(report: dict) -> None:
    """Add each package's repository and each result's source link to the report."""
    report['package_repos'] = package_repos(report)
    for _, _, _, result in iter_results(report):
        result['link'] = source_link(result['path'], result['line'], report)


def issues_url(package: str, report: dict) -> tuple:
    """Return (issues page, whether it is the package's own repository)."""
    repo = report['package_repos'].get(package)
    base = github_base(report['repos'][repo]['url']) if repo else None
    if base:
        return f'{base}/issues', True
    return report['config']['fallback_issues'], False


def package_results(report: dict) -> dict:
    """Return {package: {tool: {rule: [results]}}} for every result in the report."""
    files = {}
    for package, tool, rule, result in iter_results(report):
        files.setdefault(package, {}).setdefault(tool, {}).setdefault(rule, []).append(result)
    return files


def _key(tool: str, rule: str, result: dict) -> tuple:
    # Line numbers move when code above a result changes, so they do not identify it.
    return tool, rule, result['path'], result['message']


def diff_results(current: dict, previous: dict) -> dict:
    """Return {'added': [...], 'removed': [...]} between two {tool: {rule: [results]}} maps.

    A result is identified by its tool, rule, path, and message. Each listed result also names
    its tool and rule.
    """
    def flatten(results):
        return [(_key(tool, rule, result), {'tool': tool, 'rule': rule, **result})
                for tool, rules in results.items() for rule, items in rules.items()
                for result in items]
    before = Counter(key for key, _ in flatten(previous))
    now = Counter(key for key, _ in flatten(current))
    added, removed = [], []
    for key, result in flatten(current):
        if before[key]:
            before[key] -= 1
        else:
            added.append(result)
    for key, result in flatten(previous):
        if now[key]:
            now[key] -= 1
        else:
            removed.append(result)
    return {'added': added, 'removed': removed}


def issue_body(package: str, tool: str, rule: str, n: int, doc: Optional[dict],
               examples: list, report: dict) -> str:
    archive = report['timestamp'] or 'with no timestamp'
    lines = [f'`{tool}` reports `{rule}` {n} times in `{package}` in the build results archive '
             f'{archive}.', '']
    if doc:
        lines += [f'Rule: {doc["text"]}' + (f' ({doc["url"]})' if doc.get('url') else ''), '']
    lines.append('Examples:' if n <= len(examples) else f'The first {len(examples)}:')
    for example in examples:
        where = example['link'] or f'`{example["path"]}:{example["line"]}`'
        lines.append(f'- {where}: {example["message"]}')
    if report.get('report_url'):
        lines += ['', f'Report: {report["report_url"]}']
    return '\n'.join(lines)


def package_details(report: dict, tracked: dict, tools: list, label, is_config) -> dict:
    """Return {package: HTML} for each package with results.

    Each tool with results gets a collapsed group of the rules it reported, in the order of tools.
    label(tool, counts) gives the group's (css class, summary text), and is_config(tool, rule)
    says whether a rule is about the analyzer's own setup.
    """
    esc = html.escape
    docs = {(d['tool'], d['rule']): d for d in report['rule_docs']}
    sections = {}
    for package, entry in sorted(report['packages'].items()):
        groups = []
        for tool in tools:
            counts = entry.get(tool)
            if not counts or not counts['results']:
                continue
            blocks = [_rule_block(package, tool, rule, n, counts, docs, tracked, report,
                                  is_config(tool, rule))
                      for rule, n in counts['rules'].items()]
            css, text = label(tool, counts)
            groups.append(f'<details class="tool"><summary><span class="{css}">{esc(tool)}: '
                          f'{esc(text)}</span></summary>\n{"".join(blocks)}</details>\n')
        if not groups:
            continue
        issues, own = issues_url(package, report)
        if own:
            repo_name = report['package_repos'][package]
            repo = report['repos'][repo_name]
            base = esc(github_base(repo['url']))
            where = (f'Source: <a href="{base}">{esc(repo_name)}</a> '
                     f'at {esc(repo["version"][:7])}. Issues: <a href="{esc(issues)}">'
                     f'{esc(issues)}</a>.')
        else:
            where = ('The archive does not show which repository this package comes from. '
                     f'File issues at <a href="{esc(issues)}">{esc(issues)}</a>.')
        results = esc(f'packages/{package}.json')
        sections[package] = (f'<p>{where} <a class="results-file" href="{results}">'
                             f'All results as JSON</a>.</p>\n{_changes(package, report)}'
                             f'{"".join(groups)}')
    return sections


def _changes(package: str, report: dict) -> str:
    """Return the collapsed list of results added and removed since the previous archive."""
    changes = report.get('changes')
    if changes is None:
        return ''
    counts = changes.get(package)
    if counts is None:
        return '<p>No earlier results for this package to compare with.</p>\n'
    if not counts['added'] and not counts['removed']:
        return '<p>No results added or removed since the previous archive.</p>\n'
    lists = ''.join(
        f'<h4>{title}</h4><ul class="changes" data-kind="{kind}">'
        f'<li>{_count(counts[kind], "result")}, loaded when the package is opened.</li></ul>'
        for kind, title in (('added', 'New'), ('removed', 'Gone')) if counts[kind])
    return (f'<details class="changes"><summary><span class="new">Since the previous archive: '
            f'{counts["added"]} new, {counts["removed"]} gone</span></summary>\n'
            f'{lists}</details>\n')


def _rule_block(package, tool, rule, n, counts, docs, tracked, report, config):
    esc = html.escape
    doc = docs.get((tool, rule))
    info = report['tool_info'].get(tool)
    if doc:
        text = esc(doc['text'])
        if doc.get('url'):
            text += f' (<a href="{esc(doc["url"])}">documentation</a>)'
    elif info:
        text = f'Tool documentation: <a href="{esc(info)}">{esc(info)}</a>.'
    else:
        text = ''
    # Filled in from the package's result file when the package is opened.
    results = (f'<ul class="results" data-tool="{esc(tool)}" data-rule="{esc(rule)}">'
               f'<li>{_count(n, "result")}, loaded when the package is opened.</li></ul>')
    # A config error is a problem with the analysis setup, not with the package.
    issues = report['config']['fallback_issues'] if config else issues_url(package, report)[0]
    search = f'{issues}?q={urllib.parse.quote(f"is:issue {rule}")}'
    issue = tracked.get((package, tool, rule))
    if issue:
        action = f'Tracked in <a href="{esc(issue["url"])}">{esc(issue["title"])}</a>.'
    else:
        title = f'{tool} reports {rule} in {package}' + (' (analysis setup)' if config else '')
        examples = counts['items'][rule][:ISSUE_EXAMPLES]
        body = issue_body(package, tool, rule, n, doc, examples, report)
        new = f'{issues}/new?' + urllib.parse.urlencode({'title': title, 'body': body})
        entry = '\n'.join([
            '[[finding]]', f'package = {json.dumps(package)}', f'tool = {json.dumps(tool)}',
            f'rule = {json.dumps(rule)}', f'title = {json.dumps(title)}',
            'url = "<the issue URL>"'])
        note = ('This is about the analysis setup, so the links below go to the project that '
                'runs the analysis. ' if config else '')
        action = (f'Not tracked. {note}<a href="{esc(search)}">Search existing issues</a> or '
                  f'<a href="{esc(new)}">file an issue</a> with these details filled in.'
                  f'<details><summary>Known issues entry</summary><pre>{esc(entry)}</pre>'
                  '</details>')
    css = 'tracked' if issue else 'config' if config else 'findings'
    return (f'<div class="rule"><h4><span class="{css}">{esc(tool)} {esc(rule)}</span>: {n}</h4>\n'
            + (f'<p>{text}</p>\n' if text else '')
            + f'{results}\n<p>{action}</p></div>\n')


def _count(n: int, noun: str) -> str:
    return f'{n} {noun}' + ('s' if n != 1 else '')
