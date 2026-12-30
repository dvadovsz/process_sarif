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

import pytest

from process_sarif import inputs


def write(tmp_path, text):
    path = tmp_path / 'input.toml'
    path.write_text(text)
    return str(path)


def test_config_overrides_defaults(tmp_path):
    config = inputs.load_config(write(tmp_path, 'title = "Demo"\ntool_order = ["Cobra"]\n'))

    assert config['title'] == 'Demo'
    assert config['tool_order'] == ['Cobra']
    assert config['workspace_src'] == inputs.DEFAULT_CONFIG['workspace_src']


@pytest.mark.parametrize('text, error', [
    ('titel = "x"\n', 'unknown key titel'),
    ('tool_order = "Cobra"\n', 'tool_order must be a list'),
    ('fallback_issues = "http://example.com"\n', 'not an https:// link'),
    ('category_rules = [{tool = "cppcheck", rule = "x"}]\n', 'one of the categories'),
    ('category_rules = [{tool = 7, rule = "x", category = "setup"}]\n', 'one of the categories'),
    ('category_rules = [{tool = "a", rule = "x", category = "nope"}]\n', 'one of the categories'),
    ('categories = [{id = "a", label = "A"}, {id = "a", label = "B"}]\ndefault_category = "a"\n',
     'an id twice'),
    ('categories = [{id = "A b", label = "A"}]\ndefault_category = "A b"\n', 'lowercase'),
    ('categories = [{id = "a", label = "A", hidden = "yes"}]\ndefault_category = "a"\n',
     'true or false'),
    ('default_category = "nope"\n', 'not one of the categories'),
    ('tool_order = ["Cobra", "Cobra"]\n', 'distinct tool names'),
    ('workspace_src = "/spaceros_ws/src"\n', 'must end with /'),
])
def test_config_rejects_mistakes(tmp_path, text, error):
    with pytest.raises(ValueError, match=error):
        inputs.load_config(write(tmp_path, text))


@pytest.mark.parametrize('text, error', [
    ('[[findings]]\ntitle = "typo"\n', 'unknown tables findings'),
    ('[[finding]]\npackage = "rcl"\n', 'missing tool, rule, title, url'),
    ('[[gap]]\ntitle = "x"\nuri = "https://example.com"\n', 'unknown keys uri'),
    ('[[gap]]\ntitle = "x"\nurl = "javascript:alert(1)"\n', 'not an https:// link'),
    ('[[gap]]\ntitle = 7\n', 'must be a string'),
    ('[[gap]]\ntitle = "x"\n[[gap]]\ntitle = "x"\n', 'duplicate'),
])
def test_known_issues_reject_mistakes(tmp_path, text, error):
    with pytest.raises(ValueError, match=error):
        inputs.load_tables(write(tmp_path, text), ('finding', 'gap'))


def test_rule_docs_load_and_reject_mistakes(tmp_path):
    path = write(tmp_path, '[[rule]]\ntool = "cppcheck"\nrule = "x"\ntext = "Means x."\n')
    assert inputs.load_tables(path, ('rule',)) == {
        'rule': [{'tool': 'cppcheck', 'rule': 'x', 'text': 'Means x.'}]}

    with pytest.raises(ValueError, match='missing rule, text'):
        inputs.load_tables(write(tmp_path, '[[rule]]\ntool = "cppcheck"\n'), ('rule',))
