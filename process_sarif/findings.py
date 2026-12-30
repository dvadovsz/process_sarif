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

"""Source links, rule documentation, and the per-package findings detail for the report."""

import html
import json
import re
import tomllib
from typing import Optional
import urllib.parse

# Where colcon builds Space ROS, as recorded in the SARIF of a build results archive.
WORKSPACE_SRC = '/spaceros_ws/src/'
# Where to file an issue when a finding cannot be traced to its source repository.
DEFAULT_ISSUES = 'https://github.com/space-ros/space-ros/issues'
EXAMPLES_PER_RULE = 5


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


def locate(path: str, repos: dict) -> Optional[tuple]:
    """Return (repository directory, path in the repository) for a path under the workspace."""
    if not path.startswith(WORKSPACE_SRC):
        return None
    rest = path[len(WORKSPACE_SRC):]
    for name in sorted(repos, key=len, reverse=True):
        if rest.startswith(name + '/'):
            return name, rest[len(name) + 1:]
    return None


def package_sources(report: dict) -> dict:
    """Return, per package, its repository and its directory in it, found from absolute paths.

    Some tools (uncrustify, ament_copyright) report paths relative to the package, so the
    directory is needed to link them.
    """
    repos = report['repos']
    sources = {}
    for package, entry in report['packages'].items():
        for counts in entry.values():
            for examples in counts['examples'].values():
                for example in examples:
                    found = locate(example['path'], repos)
                    if not found:
                        continue
                    name, in_repo = found
                    parts = in_repo.split('/')
                    root = '/'.join(parts[:parts.index(package) + 1]) if package in parts else ''
                    if package not in sources or (root and not sources[package]['root']):
                        sources[package] = {'repo': name, 'root': root}
    return sources


def source_link(path: str, line: int, package: str, report: dict) -> Optional[str]:
    """Return a link to a result's line at the exact commit that was analyzed, if one exists."""
    repos = report['repos']
    found = locate(path, repos)
    if found is None and not path.startswith('/'):
        source = report['package_sources'].get(package)
        if source and source['root']:
            found = source['repo'], f'{source["root"]}/{path}'
    if found is None:
        return None
    name, in_repo = found
    base = github_base(repos[name]['url'])
    if base is None:
        return None
    anchor = f'#L{line}' if line and line > 0 else ''
    return f'{base}/blob/{repos[name]["version"]}/{urllib.parse.quote(in_repo)}{anchor}'


def issues_url(package: str, report: dict) -> tuple:
    """Return (issues page, whether it is the package's own repository)."""
    source = report['package_sources'].get(package)
    if source:
        base = github_base(report['repos'][source['repo']]['url'])
        if base:
            return f'{base}/issues', True
    return DEFAULT_ISSUES, False


def load_rule_docs(path: str) -> list:
    """Read a TOML file of [[rule]] tables: tool, rule, text, and an optional https url."""
    with open(path, 'rb') as f:
        data = tomllib.load(f)
    unknown = set(data) - {'rule'}
    if unknown:
        raise ValueError(f'{path}: unknown tables {", ".join(sorted(unknown))}')
    for entry in data.get('rule', []):
        missing = [key for key in ('tool', 'rule', 'text') if key not in entry]
        if missing:
            raise ValueError(f'{path}: a [[rule]] entry is missing {", ".join(missing)}')
        if 'url' in entry and not entry['url'].startswith('https://'):
            raise ValueError(f'{path}: {entry["url"]} is not an https:// link')
    return data.get('rule', [])


def issue_body(package: str, tool: str, rule: str, n: int, doc: Optional[dict],
               examples: list, report: dict) -> str:
    lines = [f'`{tool}` reports `{rule}` {n} times in `{package}` in the Space ROS build '
             f'results archive {report["timestamp"]}.', '']
    if doc:
        lines += [f'Rule: {doc["text"]}' + (f' ({doc["url"]})' if doc.get('url') else ''), '']
    lines.append('Examples:')
    for example in examples:
        where = example['link'] or f'`{example["path"]}:{example["line"]}`'
        lines.append(f'- {where}: {example["message"]}')
    if report.get('report_url'):
        lines += ['', f'Report: {report["report_url"]}']
    return '\n'.join(lines)


def package_details(report: dict, tracked: dict, config_rules: set, tools: list,
                    label) -> dict:
    """Return {package: HTML} for each package with results.

    Each tool with results gets a collapsed group of the rules it reported, in the order of tools.
    label(tool, counts) gives the group's (css class, summary text).
    """
    esc = html.escape
    docs = {(d['tool'], d['rule']): d for d in report.get('rule_docs', [])}
    sections = {}
    for package, entry in sorted(report['packages'].items()):
        groups = []
        for tool in tools:
            counts = entry.get(tool)
            if not counts or not counts['results']:
                continue
            blocks = [_rule_block(package, tool, rule, n, counts, docs, tracked, report,
                                  (tool, rule) in config_rules)
                      for rule, n in counts['rules'].items()]
            css, text = label(tool, counts)
            groups.append(f'<details class="tool"><summary><span class="{css}">{esc(tool)}: '
                          f'{esc(text)}</span></summary>\n{"".join(blocks)}</details>\n')
        if not groups:
            continue
        issues, own = issues_url(package, report)
        source = report['package_sources'].get(package)
        if own:
            repo = report['repos'][source['repo']]
            base = esc(github_base(repo['url']))
            where = (f'Source: <a href="{base}">{esc(source["repo"])}</a> '
                     f'at {esc(repo["version"][:7])}. Issues: <a href="{esc(issues)}">'
                     f'{esc(issues)}</a>.')
        else:
            where = ('The archive does not show which repository this package comes from. '
                     f'File issues at <a href="{esc(issues)}">{esc(issues)}</a>.')
        sections[package] = f'<p>{where}</p>\n{"".join(groups)}'
    return sections


def _rule_block(package, tool, rule, n, counts, docs, tracked, report, config):
    esc = html.escape
    doc = docs.get((tool, rule))
    info = report.get('tool_info', {}).get(tool)
    if doc:
        text = esc(doc['text'])
        if doc.get('url'):
            text += f' (<a href="{esc(doc["url"])}">documentation</a>)'
    else:
        text = 'No documentation found for this rule.'
        if info:
            text += f' The tool is documented at <a href="{esc(info)}">{esc(info)}</a>.'
    examples = counts['examples'].get(rule, [])
    items = []
    for example in examples:
        where = f'{esc(example["path"])}:{example["line"]}'
        if example['link']:
            where = f'<a href="{esc(example["link"])}">{where}</a>'
        items.append(f'<li>{where}: {esc(example["message"])}</li>')
    more = f'<li>and {n - len(examples)} more</li>' if n > len(examples) else ''
    # A config error is a problem with the Space ROS analysis setup, not with the package.
    issues = DEFAULT_ISSUES if config else issues_url(package, report)[0]
    search = f'{issues}?q={urllib.parse.quote(f"is:issue {rule}")}'
    issue = tracked.get((package, tool, rule))
    if issue:
        action = f'Tracked in <a href="{esc(issue["url"])}">{esc(issue["title"])}</a>.'
    else:
        title = f'{tool} reports {rule} in {package}' + (' (analysis setup)' if config else '')
        body = issue_body(package, tool, rule, n, doc, examples, report)
        new = f'{issues}/new?' + urllib.parse.urlencode({'title': title, 'body': body})
        entry = '\n'.join([
            '[[finding]]', f'package = {json.dumps(package)}', f'tool = {json.dumps(tool)}',
            f'rule = {json.dumps(rule)}', f'title = {json.dumps(title)}',
            'url = "<the issue URL>"'])
        note = ('This is about the analysis setup, so the links below go to Space ROS. '
                if config else '')
        action = (f'Not tracked. {note}<a href="{esc(search)}">Search existing issues</a> or '
                  f'<a href="{esc(new)}">file an issue</a> with these details filled in.'
                  f'<details><summary>Known issues entry</summary><pre>{esc(entry)}</pre>'
                  '</details>')
    css = 'tracked' if issue else 'config' if config else 'findings'
    return (f'<div class="rule"><h4><span class="{css}">{esc(tool)} {esc(rule)}</span>: {n}</h4>\n'
            f'<p>{text}</p>\n<ul>{"".join(items)}{more}</ul>\n<p>{action}</p></div>\n')
