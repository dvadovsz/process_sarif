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


class Categories:
    """The configured categories of results, and which category each tool's rule is in."""

    def __init__(self, config: dict):
        self.all = config['categories']
        self.setup = {c['id'] for c in self.all if c.get('setup')}
        self.hidden = {c['id'] for c in self.all if c.get('hidden')}
        self._rules = config['category_rules']
        self._default = config['default_category']
        self._known = {}

    def of(self, tool: str, rule: str) -> str:
        """Return the category of a tool's rule: the first category_rules entry that matches."""
        if (tool, rule) not in self._known:
            self._known[(tool, rule)] = next(
                (entry['category'] for entry in self._rules
                 if entry['tool'] == tool and _matches(entry['rule'], rule)), self._default)
        return self._known[(tool, rule)]


def _matches(pattern: str, rule: str) -> bool:
    if pattern.endswith('*'):
        return rule.startswith(pattern[:-1])
    return rule == pattern


def config_errors(counts: dict, categories: Categories) -> int:
    """Return how many of a tool's results in one package are about its own setup."""
    return sum(n for category, n in counts['categories'].items() if category in categories.setup)


def status(tool: str, counts, categories: Categories, hidden=frozenset()) -> tuple:
    """Return (css class, short label) for one tool's results in one package.

    Results in hidden categories are left out of the label.
    """
    if counts is None:
        return 'none', 'not run'
    shown = {c: n for c, n in counts['categories'].items() if c not in hidden}
    config = sum(n for c, n in shown.items() if c in categories.setup)
    findings = sum(shown.values()) - config
    if findings:
        return 'findings', count_noun(findings, 'finding')
    if config:
        return 'config', count_noun(config, 'config error')
    return 'clean', 'no findings'


def count_noun(n: int, noun: str) -> str:
    return f'{n} {noun}' + ('s' if n != 1 else '')


def parse_repos(text: Optional[str]) -> dict:
    """Return {workspace directory: {'url', 'version'}} from a `vcs export --exact` file."""
    repos = {}
    for name, body in re.findall(r'^ {2}(\S+):\n((?: {4}.*\n?)+)', text or '', re.M):
        fields = dict(re.findall(r'^ {4}(\w+): (\S+)', body, re.M))
        if 'url' in fields and 'version' in fields:
            repos[name] = {'url': fields['url'], 'version': fields['version']}
    return repos


def github_base(url: str) -> Optional[str]:
    """Return https://github.com/<owner>/<repo> for a GitHub clone URL, else None."""
    match = re.fullmatch(r'https://github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?/?$', url)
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


def package_details(report: dict, tracked: dict, tools: list) -> dict:
    """Return {package: HTML} for each package with results, or with changes to show.

    Each tool with results gets a collapsed group of the rules it reported, in the order of tools.
    """
    esc = html.escape
    categories = Categories(report['config'])
    docs = {(d['tool'], d['rule']): d for d in report['rule_docs']}
    changes = report.get('changes') or {}
    sections = {}
    for package, entry in sorted(report['packages'].items()):
        groups = []
        for tool in tools:
            counts = entry.get(tool)
            if not counts or not counts['results']:
                continue
            blocks = [_rule_block(package, tool, rule, n, counts, docs, tracked, report,
                                  categories.of(tool, rule), categories)
                      for rule, n in counts['rules'].items()]
            css, text = status(tool, counts, categories, categories.hidden)
            data = esc(json.dumps(counts['categories'], sort_keys=True))
            groups.append(f'<details class="tool"><summary><span class="{css} group" '
                          f'data-tool="{esc(tool)}" data-counts="{data}">{esc(tool)}: '
                          f'<span class="label">{esc(text)}</span></span></summary>\n'
                          f'{"".join(blocks)}</details>\n')
        changed = changes.get(package, {})
        if not groups and not changed.get('added') and not changed.get('removed'):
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
        return '<p>This package was not in the previous archive.</p>\n'
    if not counts['added'] and not counts['removed']:
        return '<p>No results added or removed since the previous archive.</p>\n'
    lists = ''.join(
        f'<h4>{title}</h4><ul class="changes" data-kind="{kind}">'
        f'<li>{count_noun(counts[kind], "result")}, loaded when the package is opened.</li></ul>'
        for kind, title in (('added', 'New'), ('removed', 'Gone')) if counts[kind])
    return (f'<details class="changes"><summary><span class="new">Since the previous archive: '
            f'{counts["added"]} new, {counts["removed"]} gone</span></summary>\n'
            f'{lists}</details>\n')


def _description(doc, info) -> str:
    """Return what a rule means, from its rule docs entry or the tool's own documentation."""
    esc = html.escape
    if doc:
        text = esc(doc['text'])
        if doc.get('url'):
            text += f' (<a href="{esc(doc["url"])}">documentation</a>)'
        return text
    if info:
        return f'Tool documentation: <a href="{esc(info)}">{esc(info)}</a>.'
    return ''


def _rule_block(package, tool, rule, n, counts, docs, tracked, report, category, categories):
    esc = html.escape
    config = category in categories.setup
    doc = docs.get((tool, rule))
    text = _description(doc, report['tool_info'].get(tool))
    # Filled in from the package's result file when the package is opened.
    results = (f'<ul class="results" data-tool="{esc(tool)}" data-rule="{esc(rule)}">'
               f'<li>{count_noun(n, "result")}, loaded when the package is opened.</li></ul>')
    issue = tracked.get((package, tool, rule))
    action = _action(package, tool, rule, n, counts, doc, issue, report, config)
    if issue:
        css = 'tracked'
    elif config:
        css = 'config'
    else:
        css = 'findings'
    label = next(c['label'] for c in categories.all if c['id'] == category)
    return (f'<div class="rule" data-category="{esc(category)}"><h4><span class="{css}">'
            f'{esc(tool)} {esc(rule)}</span>: {n} <small>{esc(label)}</small></h4>\n'
            + (f'<p>{text}</p>\n' if text else '')
            + f'{results}\n<p>{action}</p></div>\n')


def _action(package, tool, rule, n, counts, doc, issue, report, config) -> str:
    """Return the link to a rule's tracking issue, or the links to find or file one."""
    esc = html.escape
    if issue:
        return f'Tracked in <a href="{esc(issue["url"])}">{esc(issue["title"])}</a>.'
    # A config error is a problem with the analysis setup, not with the package.
    issues = report['config']['fallback_issues'] if config else issues_url(package, report)[0]
    search = f'{issues}?q={urllib.parse.quote(f"is:issue {rule}")}'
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
    return (f'Not tracked. {note}<a href="{esc(search)}">Search existing issues</a> or '
            f'<a href="{esc(new)}">file an issue</a> with these details filled in.'
            f'<details><summary>Known issues entry</summary><pre>{esc(entry)}</pre>'
            '</details>')
