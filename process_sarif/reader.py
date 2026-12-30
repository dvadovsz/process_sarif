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

"""Read an untrusted build results archive and its SARIF files, within fixed budgets."""

import json
import os
import pathlib
import tarfile

# Budgets, about ten times the largest Space ROS archive seen so far: 1,596 members, 18 MB
# unpacked, and 7,000 results in all, the most in one file 805 in a 561 KB file.
MAX_MEMBERS = 20_000
MAX_UNPACKED_BYTES = 256 * 2**20
MAX_SARIF_BYTES = 32 * 2**20
MAX_RESULTS_PER_FILE = 100_000
MAX_RESULTS = 200_000
# Longer messages are cut, so one result cannot bloat the page or a prefilled issue.
MAX_MESSAGE = 1000


def check_archive(archive: tarfile.TarFile) -> None:
    """Reject an archive over budget, or with anything but regular files and directories.

    Members are counted as they are read, so a huge archive is rejected without reading it all.
    """
    members = unpacked = 0
    for member in archive:
        members += 1
        if members > MAX_MEMBERS:
            raise ValueError(f'archive has more than {MAX_MEMBERS} members')
        if not (member.isfile() or member.isdir()):
            raise ValueError(f'archive member {member.name} is not a regular file or directory')
        if member.name.endswith('.sarif') and member.size > MAX_SARIF_BYTES:
            raise ValueError(
                f'archive member {member.name} is larger than {MAX_SARIF_BYTES} bytes')
        unpacked += member.size
        if unpacked > MAX_UNPACKED_BYTES:
            raise ValueError(f'archive unpacks to more than {MAX_UNPACKED_BYTES} bytes')


def read_sarif(path: pathlib.Path) -> list:
    """Return [(tool, https information URI or None, [(rule, level, result)])], one per run.

    Every run and every result is kept, including identical ones, and every value taken from the
    file is checked, so malformed input raises ValueError and fails this file only.
    """
    if path.stat().st_size > MAX_SARIF_BYTES:
        raise ValueError(f'{path} is larger than {MAX_SARIF_BYTES} bytes')
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except (UnicodeDecodeError, RecursionError) as error:
        raise ValueError(f'{path} is not readable JSON') from error
    runs = data.get('runs') if isinstance(data, dict) else None
    if not isinstance(runs, list):
        raise ValueError(f'{path} has no runs')
    total = sum(len(run.get('results') or []) for run in runs if isinstance(run, dict))
    if total > MAX_RESULTS_PER_FILE:
        raise ValueError(f'{path} has more than {MAX_RESULTS_PER_FILE} results')
    return [_read_run(run) for run in runs]


def _read_run(run) -> tuple:
    driver = run.get('tool', {}).get('driver') if isinstance(run, dict) else None
    tool = driver.get('name') if isinstance(driver, dict) else None
    if not isinstance(tool, str) or not tool:
        raise ValueError('a run has no tool name')
    info = driver.get('informationUri')
    info = info if isinstance(info, str) and info.startswith('https://') else None
    artifacts = run.get('artifacts') or []
    results = run.get('results') or []
    if not isinstance(artifacts, list) or not isinstance(results, list):
        raise ValueError('a run has malformed artifacts or results')
    return tool, info, [_read_result(tool, result, artifacts) for result in results]


def _read_result(tool: str, result, artifacts: list) -> tuple:
    if not isinstance(result, dict):
        raise ValueError('a result is not an object')
    message = (result.get('message') or {}).get('text', '')
    level = result.get('level', 'warning')
    rule = result.get('ruleId')
    if not isinstance(message, str) or not isinstance(level, str):
        raise ValueError('a result has a malformed message or level')
    return (rule_name(tool, rule, message), level,
            {'path': _path(result, artifacts), 'line': _line(result),
             'message': message[:MAX_MESSAGE]})


def _location(result: dict) -> dict:
    locations = result.get('locations')
    if not isinstance(locations, list) or not locations:
        raise ValueError('a result has no location')
    physical = locations[0].get('physicalLocation') if isinstance(locations[0], dict) else None
    if not isinstance(physical, dict):
        raise ValueError('a result has no physical location')
    return physical


def _path(result: dict, artifacts: list) -> str:
    """Return the result's file, from its artifact location or the artifact it indexes."""
    location = _location(result).get('artifactLocation')
    if not isinstance(location, dict):
        raise ValueError('a result has no artifact location')
    if 'index' in location:
        index = location['index']
        if type(index) is not int or not 0 <= index < len(artifacts):
            raise ValueError('a result indexes an artifact that does not exist')
        location = (artifacts[index] or {}).get('location')
        if not isinstance(location, dict):
            raise ValueError('an artifact has no location')
    uri, base = location.get('uri', ''), location.get('uriBaseId', '')
    if not isinstance(uri, str) or not isinstance(base, str):
        raise ValueError('a result has a malformed file')
    # ament's linters write an absolute uriBaseId rather than a key into originalUriBaseIds.
    return os.path.join(base, uri)


def _line(result: dict) -> int:
    region = _location(result).get('region') or {}
    line = region.get('startLine', -1) if isinstance(region, dict) else -1
    # SARIF says startLine is an integer. Anything else is not shown.
    return line if type(line) is int else -1


def rule_name(tool: str, rule, message: str) -> str:
    """Return the name of the rule a result violated."""
    # Cobra numbers its SARIF rules per result (R0, R1, ...) and puts the JPL rule in the
    # message, so the message names the rule.
    if tool == 'Cobra':
        return message
    return str(rule) if rule else message
