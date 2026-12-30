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

"""The report's TOML inputs: its configuration, known issues, and rule documentation."""

import tomllib

# Defaults for a Space ROS build results archive. A --config file overrides any of them.
DEFAULT_CONFIG = {
    'title': 'Space ROS static analysis results',
    # Where colcon builds the workspace, as recorded in the SARIF paths.
    'workspace_src': '/spaceros_ws/src/',
    # Where to file an issue that cannot be traced to a package's own repository.
    'fallback_issues': 'https://github.com/space-ros/space-ros/issues',
    # Column order. Tools not listed follow, alphabetically.
    'tool_order': [],
    # Rules that report a problem with the analyzer's own setup rather than with the code.
    # cppcheck's misra-config means the MISRA add-on could not resolve an identifier.
    'config_rules': [{'tool': 'cppcheck', 'rule': 'misra-config'}],
}

# For each table: the keys it must have, the keys it may have, and the keys that identify it.
TABLES = {
    'finding': (('package', 'tool', 'rule', 'title', 'url'), (), ('package', 'tool', 'rule')),
    'gap': (('title',), ('url',), ('title',)),
    'rule': (('tool', 'rule', 'text'), ('url',), ('tool', 'rule')),
}


def load_config(path: str) -> dict:
    """Return DEFAULT_CONFIG updated from a TOML file, rejecting unknown or mistyped keys."""
    with open(path, 'rb') as f:
        data = tomllib.load(f)
    config = dict(DEFAULT_CONFIG)
    for key, value in data.items():
        if key not in DEFAULT_CONFIG:
            raise ValueError(f'{path}: unknown key {key}')
        if type(value) is not type(DEFAULT_CONFIG[key]):
            raise ValueError(f'{path}: {key} must be a {type(DEFAULT_CONFIG[key]).__name__}')
        config[key] = value
    if not config['fallback_issues'].startswith('https://'):
        raise ValueError(f'{path}: fallback_issues is not an https:// link')
    if not config['workspace_src'].endswith('/'):
        raise ValueError(f'{path}: workspace_src must end with /')
    tools = config['tool_order']
    if not all(_name(tool) for tool in tools) or len(set(tools)) != len(tools):
        raise ValueError(f'{path}: tool_order must list distinct tool names')
    rules = config['config_rules']
    if not all(isinstance(rule, dict) and set(rule) == {'tool', 'rule'}
               and _name(rule['tool']) and _name(rule['rule']) for rule in rules):
        raise ValueError(f'{path}: each config_rules entry needs exactly a tool and a rule name')
    if len({(rule['tool'], rule['rule']) for rule in rules}) != len(rules):
        raise ValueError(f'{path}: config_rules lists a rule twice')
    return config


def _name(value) -> bool:
    return isinstance(value, str) and bool(value)


def load_tables(path: str, kinds: tuple) -> dict:
    """Return {kind: [entries]} from a TOML file of [[kind]] tables, checking every entry.

    Unknown tables and keys, missing keys, non-string values, links that are not https, and
    duplicate entries are errors, so a typo cannot silently drop an entry or a link.
    """
    with open(path, 'rb') as f:
        data = tomllib.load(f)
    unknown = set(data) - set(kinds)
    if unknown:
        raise ValueError(f'{path}: unknown tables {", ".join(sorted(unknown))}')
    for kind in kinds:
        identity = TABLES[kind][2]
        seen = set()
        for entry in data.get(kind, []):
            _check_entry(path, kind, entry)
            key = tuple(entry[k] for k in identity)
            if key in seen:
                raise ValueError(f'{path}: duplicate [[{kind}]] entry {key}')
            seen.add(key)
    return {kind: data.get(kind, []) for kind in kinds}


def _check_entry(path: str, kind: str, entry: dict) -> None:
    required, optional, _ = TABLES[kind]
    missing = [key for key in required if key not in entry]
    extra = sorted(set(entry) - set(required) - set(optional))
    if missing or extra:
        raise ValueError(f'{path}: a [[{kind}]] entry is missing '
                         f'{", ".join(missing) or "nothing"} and has unknown keys '
                         f'{", ".join(extra) or "none"}')
    if not all(isinstance(value, str) for value in entry.values()):
        raise ValueError(f'{path}: every [[{kind}]] value must be a string')
    if 'url' in entry and not entry['url'].startswith('https://'):
        raise ValueError(f'{path}: {entry["url"]} is not an https:// link')
