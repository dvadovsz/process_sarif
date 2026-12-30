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
import json
import os
import pathlib
import shutil
import tarfile
import tempfile

from . import findings as details
from . import inputs, page, reader

# Bumped when report.json or the package files change shape. An earlier report with another
# version is not compared with.
REPORT_VERSION = 3
ENCODING = 'utf-8'


def load_archive(path: str, config: dict = inputs.DEFAULT_CONFIG) -> dict:
    """Return the report dict for a build results archive, extracted or as .tar.bz2."""
    if os.path.isdir(path):
        return load_archive_dir(pathlib.Path(path), config)
    with tempfile.TemporaryDirectory() as tmp, tarfile.open(path, 'r:bz2') as archive:
        reader.check_archive(archive)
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
    total = 0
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
            runs = reader.read_sarif(sarif_path)
        except ValueError:
            report['unparsed_sarif'].append(relative)
            continue
        total += sum(len(results) for _, _, results in runs)
        if total > reader.MAX_RESULTS:
            raise ValueError(f'the archive has more than {reader.MAX_RESULTS} results')
        for tool, info, results in runs:
            _add_run(report, entry, tool, info, results)
    _finish_counts(report, details.Categories(config))
    report['tools'] = sorted({tool for entry in report['packages'].values() for tool in entry})
    details.add_links(report)
    return report


def _finish_counts(report: dict, categories) -> None:
    """Order each tool's rules by count, and count its results by category."""
    for entry in report['packages'].values():
        for tool, counts in entry.items():
            counts['levels'] = dict(counts['levels'])
            counts['rules'] = dict(counts['rules'].most_common())
            by_category = Counter()
            for rule, n in counts['rules'].items():
                by_category[categories.of(tool, rule)] += n
            counts['categories'] = dict(by_category)


def _add_run(report: dict, entry: dict, tool: str, info, results: list) -> None:
    if info:
        report['tool_info'][tool] = info
    counts = entry.setdefault(
        tool, {'results': 0, 'levels': Counter(), 'rules': Counter(), 'items': {}})
    for rule, level, result in results:
        counts['results'] += 1
        counts['levels'][level] += 1
        counts['rules'][rule] += 1
        counts['items'].setdefault(rule, []).append(result)


def add_deltas(report: dict, previous: dict) -> None:
    """Record the change in each result count since the previous report, and lost coverage.

    A package and tool that had SARIF before and has none now is listed as missing, so a tool
    that stops running cannot look like an improvement.
    """
    if previous.get('version') != REPORT_VERSION:
        report['previous_skipped'] = f'it is report version {previous.get("version")}'
        return
    report['previous_timestamp'] = previous.get('timestamp')
    before_packages = previous['packages']
    for package, entry in report['packages'].items():
        before = before_packages.get(package, {})
        for tool, counts in entry.items():
            if tool in before:
                counts['delta'] = counts['results'] - before[tool]['results']
    report['missing'] = sorted(
        [package, tool] for package, entry in before_packages.items() for tool in entry
        if tool not in report['packages'].get(package, {}))


def load_previous_results(previous_report: str, previous: dict):
    """Return {package: {tool: {rule: [results]}} or None} from the files beside a report.json.

    Returns None when there are no package files to compare with. A package the previous report
    analyzed has a file, so a package without one had no results. A file that is too large or not
    in the expected shape maps to None, so that package is not compared.
    """
    directory = pathlib.Path(previous_report).parent / 'packages'
    if not directory.is_dir():
        return None
    results = {}
    for package in previous['packages']:
        path = directory / f'{package}.json'
        if not details.PACKAGE_NAME.fullmatch(package):
            continue
        if not path.is_file():
            results[package] = {}
        elif path.stat().st_size > reader.MAX_SARIF_BYTES:
            results[package] = None
        else:
            try:
                results[package] = _checked_results(json.loads(path.read_text(ENCODING)))
            except (ValueError, RecursionError):
                results[package] = None
    return results


def _checked_results(data):
    """Return a package file's results if every value has the expected type, else None."""
    results = data.get('results') if isinstance(data, dict) else None
    if not isinstance(results, dict):
        return None
    for tool, rules in results.items():
        if not isinstance(rules, dict):
            return None
        for rule, items in rules.items():
            if not isinstance(items, list) or not all(map(_checked_result, items)):
                return None
    return results


def _checked_result(item) -> bool:
    return (isinstance(item, dict) and isinstance(item.get('path'), str)
            and type(item.get('line')) is int and isinstance(item.get('message'), str)
            and (item.get('link') is None
                 or (isinstance(item['link'], str) and item['link'].startswith('https://'))))


def add_changes(report: dict, previous_results: dict) -> None:
    """Record, per package, the results added and removed since the previous report.

    Results of a tool that stopped producing SARIF for a package are not counted as removed. They
    are listed as lost coverage instead.
    """
    current = details.package_results(report)
    missing = {tuple(pair) for pair in report.get('missing', [])}
    report['changes'] = {}
    report['change_items'] = {}
    report['not_compared'] = []
    for package in report['packages']:
        if package not in previous_results:
            continue
        before = previous_results[package]
        if before is None:
            report['not_compared'].append(package)
            continue
        kept = {tool: rules for tool, rules in before.items() if (package, tool) not in missing}
        diff = details.diff_results(current.get(package, {}), kept)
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


def totals(report: dict) -> dict:
    """Return the report's headline numbers, also used for trends across reports."""
    categories = details.Categories(report['config'])
    by_category = Counter()
    for entry in report['packages'].values():
        for counts in entry.values():
            by_category.update(counts['categories'])
    config = sum(n for category, n in by_category.items() if category in categories.setup)
    numbers = {'findings': sum(by_category.values()) - config, 'config_errors': config,
               'packages_analyzed': sum(1 for entry in report['packages'].values() if entry),
               'tools': len(report['tools']),
               'categories': {c['id']: by_category[c['id']] for c in categories.all}}
    if 'changes' in report:
        numbers['new'] = sum(c['added'] for c in report['changes'].values())
        numbers['gone'] = sum(c['removed'] for c in report['changes'].values())
    return numbers


def _packages_with(report: dict, test) -> int:
    categories = details.Categories(report['config'])
    return sum(1 for entry in report['packages'].values()
               if any(test(tool, counts, categories) for tool, counts in entry.items()))


def _check(name: str, status: str, detail: str) -> dict:
    return {'name': name, 'status': status, 'detail': detail}


def summarize(report: dict) -> dict:
    """Return an overall red, amber, or green status and the checks it is worst of."""
    known = report['known_issues']
    numbers = totals(report)
    tracked = sum(1 for issue in known['findings'] if issue['present'])
    unchecked = sum(1 for issue in known['findings'] if issue['present'] is None)
    unparsed = len(report['unparsed_sarif'])
    finding_packages = _packages_with(
        report, lambda tool, counts, cats: details.status(tool, counts, cats)[0] == 'findings')
    config_packages = _packages_with(
        report, lambda tool, counts, cats: details.config_errors(counts, cats) > 0)
    noun = details.count_noun
    checks = [
        _check('Analyzers run', 'green' if numbers['packages_analyzed'] else 'red',
               f'{noun(numbers["tools"], "tool")} on '
               f'{noun(numbers["packages_analyzed"], "package")}'),
        _check('Tracked defects', 'red' if tracked else 'green',
               f'{tracked} of {len(known["findings"])} tracked findings still present'),
        _check('Tracked findings not checked', 'amber' if unchecked else 'green',
               f'{unchecked} whose tool did not run on their package'),
        _check('Unparseable SARIF', 'red' if unparsed else 'green', noun(unparsed, 'file')),
        _check('Findings', 'amber' if numbers['findings'] else 'green',
               f'{numbers["findings"]} in {noun(finding_packages, "package")}'),
        _check('Analyzer setup', 'amber' if numbers['config_errors'] else 'green',
               f'{noun(numbers["config_errors"], "config error")} in '
               f'{noun(config_packages, "package")}'),
        _check('Known analysis gaps', 'amber' if known['gaps'] else 'green',
               f'{len(known["gaps"])} listed'),
    ] + _previous_checks(report, numbers)
    order = ('green', 'amber', 'red')
    return {'status': max((c['status'] for c in checks), key=order.index), 'checks': checks,
            'totals': numbers}


def _previous_checks(report: dict, numbers: dict) -> list:
    """Return the checks against the previous report, if there was one to compare with."""
    if 'previous_skipped' in report:
        return [_check('Previous archive', 'amber',
                       f'Not compared, because {report["previous_skipped"]}')]
    if 'previous_timestamp' not in report:
        return []
    missing = report['missing']
    if missing:
        lost = ', '.join(f'{tool} on {package}' for package, tool in missing[:5])
        more = ', ...' if len(missing) > 5 else ''
        coverage = _check('Coverage since the previous archive', 'red',
                          f'{details.count_noun(len(missing), "package and tool")} lost: '
                          f'{lost}{more}')
    else:
        coverage = _check('Coverage since the previous archive', 'green', 'none lost')
    if 'changes' not in report:
        return [coverage, _check('New results since the previous archive', 'amber',
                                 'Not compared, because the previous archive has no '
                                 'package files')]
    changed = sum(1 for c in report['changes'].values() if c['added'])
    skipped = report['not_compared']
    detail = (f'{numbers["new"]} new and {numbers["gone"]} gone, new results in '
              f'{details.count_noun(changed, "package")}')
    if skipped:
        detail += f'; {details.count_noun(len(skipped), "package")} not compared'
    status = 'amber' if numbers['new'] or skipped else 'green'
    return [coverage, _check('New results since the previous archive', status, detail)]


def ordered_tools(report: dict) -> list:
    """Return the report's tools in the configured order, then any others alphabetically."""
    order = [tool for tool in report['config']['tool_order'] if tool in report['tools']]
    return order + [tool for tool in report['tools'] if tool not in order]


def tool_totals(report: dict) -> dict:
    """Return, per tool, the packages it produced SARIF for and its total result count."""
    categories = details.Categories(report['config'])
    numbers = {tool: {'packages': 0, 'results': 0, 'status': Counter()}
               for tool in report['tools']}
    for entry in report['packages'].values():
        for tool in report['tools']:
            counts = entry.get(tool)
            numbers[tool]['status'][details.status(tool, counts, categories)[0]] += 1
            if counts is not None:
                numbers[tool]['packages'] += 1
                numbers[tool]['results'] += counts['results']
    return numbers


def render_html(report: dict) -> str:
    """Return the report's HTML page."""
    return page.render(report, summarize(report), ordered_tools(report), tool_totals(report))


def write_report(report: dict, output: str) -> None:
    """Write index.html, report.json, and packages/<name>.json for every package analyzed.

    Every package gets a file, empty when it has no results, so the next report can tell a package
    that had no results from one that was not analyzed. Earlier package files are removed.
    """
    packages_dir = os.path.join(output, 'packages')
    shutil.rmtree(packages_dir, ignore_errors=True)
    os.makedirs(packages_dir)
    results = details.package_results(report)
    changes = report.get('change_items', {})
    for package in report['packages']:
        data = {'results': results.get(package, {}),
                **changes.get(package, {'added': [], 'removed': []})}
        with open(os.path.join(packages_dir, f'{package}.json'), 'w', encoding=ENCODING) as f:
            json.dump(data, f, separators=(',', ':'), sort_keys=True)
    with open(os.path.join(output, 'index.html'), 'w', encoding=ENCODING) as f:
        f.write(render_html(report))
    # report.json has the counts and the summary. The results are in the package files.
    kept = {key: value for key, value in report.items() if key != 'change_items'}
    summary = {**kept, 'summary': summarize(report), 'packages': {
        package: {tool: {k: v for k, v in counts.items() if k != 'items'}
                  for tool, counts in entry.items()}
        for package, entry in report['packages'].items()}}
    with open(os.path.join(output, 'report.json'), 'w', encoding=ENCODING) as f:
        json.dump(summary, f, indent=2, sort_keys=True)


def _read(path: pathlib.Path):
    return path.read_text(ENCODING).strip() if path.is_file() else None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', help='build results archive (.tar.bz2) or extracted directory')
    parser.add_argument('-o', '--output', default='report', help='output directory')
    parser.add_argument('--config',
                        help='TOML file setting the title, workspace path, and tool order')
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
        with open(args.previous, encoding=ENCODING) as f:
            previous = json.load(f)
        add_deltas(report, previous)
        if 'previous_skipped' not in report:
            previous_results = load_previous_results(args.previous, previous)
            if previous_results is not None:
                add_changes(report, previous_results)
    if args.known_issues:
        add_known_issues(report, inputs.load_tables(args.known_issues, ('finding', 'gap')))
    if args.rule_docs:
        report['rule_docs'] = inputs.load_tables(args.rule_docs, ('rule',))['rule']
    report['report_url'] = args.report_url
    report['links'] = {'known_issues': args.known_issues_url, 'rerun': args.rerun_url}
    write_report(report, args.output)


if __name__ == '__main__':
    main()
