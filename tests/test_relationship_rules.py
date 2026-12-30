"""The relationship rules are data (SSOT/model/relationships/), and the schema
says what a rule is made of (rules.yaml beside them).

- both files keep to their shape, and name only what the model has;
- the build finds a rule that does not, and says which and why;
- a verb is one of ATT&CK's, and the list of verbs has none that no rule uses;
- the edge of a logon is written once.
"""
from __future__ import annotations

import json
import os

import pytest

from engine import superset
from go_engine import _REPO
from SSOT.utils import tree
from SSOT.utils.generator import build, build_data_model, rule_files
from test_schema import _broken_copy, _model

RULES, CASCADE = "relationships/relationships.yml", "relationships/cascade_relationships.yml"


def test_the_rules_keep_to_their_shape_and_to_the_model():
    assert rule_files.problems(_model().rules, _model()) == []


@pytest.mark.parametrize(("module", "old", "new", "found"), [
    # the shape: LinkML's own validator
    (RULES, "  fold: additive\n", "  fold: addative\n",
     "relationships.yml: 'addative' is not one of ['additive', 'most_populated'] in /dedupe/fold"),
    (RULES, "      method: shared_fuid\n", "      method: shared_fuid\n      colour: blue\n",
     "relationships.yml: Additional properties are not allowed ('colour' was unexpected) in /derived/links/1"),
    (RULES, "      method: shared_fuid\n", "", "relationships.yml: 'method' is a required property in /derived/links/1"),
    (CASCADE, "    delete: deleted\n    acl_modify: modified\n", "    delete: delted\n    acl_modify: modified\n",
     "'delted' is not one of ['accessed',"),
    # YAML reads an unquoted `on` as true, which JSON would write as another key
    (RULES, '      "on": user_session/login\n', "      on: user_session/login\n",
     "relationships.yml.derived.actors[1]: the key True is not a string; quote it in the YAML"),
    (CASCADE, "  file/timestomp:\n", "  file/timestomp:\n    on: [native.x]\n",
     "cascade_relationships.yml.association_properties.file/timestomp: the key True is not a string"),
    # the names: what a shape cannot say
    (RULES, "    - command_line\n    - user\n", "    - comand_line\n    - user\n",
     "relationships.yml: inheritance.from_owning_process: comand_line is not a field of process"),
    (RULES, "    image_path: parent_image_path\n", "    image_path: parent_path\n",
     "relationships.yml: inheritance.from_parent_process: parent_path is not a field of process"),
    (RULES, "    - access_level\n  fold", "    - acess_level\n  fold",
     "relationships.yml: dedupe.key: acess_level is not a field of any such object"),
    (RULES, '      "on": user_session/login\n', '      "on": user_session/logon\n',
     "relationships.yml: rule user_created_session: logon is not an action of user_session"),
    (RULES, "      target_source: [target_uid]", "      target_source: [target_id]",
     "relationships.yml: rule auth_subject_target: target_id is not a field of authentication"),
    (RULES, "    - name: http_file_transfer\n      identity: guid\n", "    - name: http_file_transfer\n      identity: fuid\n",
     "relationships.yml: rule http_file_transfer: fuid is not an identity"),
    (RULES, "      join: {source: native.resp_fuids, target: native.fuid}", "      # join: {source: native.resp_fuids, target: native.fuid}",
     "relationships.yml: rule http_file_transfer: guid is not content, so the rule says where each end holds it (`join`)"),
    (RULES, "    - name: http_file_transfer\n", "    - name: process_image_content\n",
     "relationships.yml: two rules are called process_image_content"),
    (RULES, "      properties: {pid: tgt_pid}\n", "      properties: {process_id: tgt_pid}\n",
     "relationships.yml: rule injection_target: process_id is not a field of process"),
    (RULES, "      node: user_account\n", "      node: user_account\n      guid_form: \"account-{value}\"\n",
     "relationships.yml: identity sid: `guid_form` is for an instance"),
    (RULES, "      node: user_account\n", "      node: user_account\n      value: sid\n",
     "relationships.yml: identity sid: `value` is for an instance"),
    (RULES, "      node: user_account\n", "", "relationships.yml: identity sid: content has its `node`"),
    # how an identity is written is said where the value is
    (RULES, "      value: logon_id\n", "      value: logon\n", "relationships.yml: identity luid: logon is not a type of car/types.yaml"),
    (RULES, "      fields: [sid, uid, owner_uid, target_uid]\n", "      fields: [sid, uid, target_uid]\n",
     "relationships.yml: identity sid: owner_uid is user_id too, and is not one of its `fields`"),
    (RULES, "      fields: [sha256_hash, sha1_hash, md5_hash] ", "      fields: [sha256_hash, sha1_hash, md5_hash, signer] ",
     "relationships.yml: identity hash: signer has no form (car/types.yaml), so two values of it cannot be compared"),
    (RULES, "      value: logon_id\n", "      value: logon_id\n      normalize: lower\n",
     "relationships.yml: Additional properties are not allowed ('normalize' was unexpected)"),
    (CASCADE, "    unlock: unlocked\n", "",
     "cascade_relationships.yml: spoke_owner.user_session: no verb for unlock"),
    (CASCADE, "    unlock: unlocked\n", "    unlock: unlocked\n    unlocked: unlocked\n",
     "cascade_relationships.yml: spoke_owner.user_session: unlocked is not an action of user_session"),
    (CASCADE, "  file/timestomp:\n", "  file/timestamp:\n",
     "cascade_relationships.yml: association_properties.file/timestamp: timestamp is not an action of file"),
    (CASCADE, "  edge:process_access: ", "  edge:process_acess: ",
     "cascade_relationships.yml: association_properties.edge:process_acess: the engine has no such edge"),
    (CASCADE, "  auth_session: created ", "  logon_session: created ",
     "cascade_relationships.yml: edges: it has file_executed, flow_contains, logon_session,"),
], ids=lambda v: None)
def test_the_build_says_which_rule_is_wrong(tmp_path, module, old, new, found):
    problems = _broken_copy(tmp_path, module, old, new)
    assert len(problems) == 1 and found in problems[0], problems


def test_the_verbs_are_attacks_and_each_is_used():
    """An edge says what happened in ATT&CK's words: the list in the schema is
    held to the pinned catalogue. A verb that no rule uses is not in it."""
    listed = set(_model().view.get_enum("RelationshipVerb").permissible_values)
    _, catalogue = build_data_model.build_superset()
    assert listed <= {r["relationship"] for r in catalogue}
    cascade, derived = tree.cascade_rules(), tree.relationship_rules()["derived"]
    used = {verb for by_action in cascade["spoke_owner"].values() for verb in by_action.values()}
    used |= {cascade["default_spoke_verb"], *cascade["edges"].values()}
    used |= {rule["relationship"] for kind in ("actors", "links", "reconstruct") for rule in derived[kind]}
    assert used - {"spoke_owner"} == listed


def test_the_engine_embeds_the_rules_as_they_are():
    for name, (_, target) in rule_files.FILES.items():
        with open(os.path.join(_REPO, target), encoding="utf-8") as fh:
            assert json.load(fh) == _model().rules.docs[name], target
    assert set(rule_files.files(_model().rules)) <= set(build.outputs(_model()))


def test_the_shared_module_says_what_a_row_inherits():
    """Anamnesis links the rows of a memory image itself, and fills them by the same list."""
    with open(tree.GO_MODEL, encoding="utf-8") as fh:
        inherits = json.load(fh)["inherits"]
    assert inherits == {"from_owning_process": tree.relationship_rules()["inheritance"]["from_owning_process"]}
    assert {"user", "sid", "uid"} <= set(inherits["from_owning_process"])


def test_the_edge_of_a_logon_is_written_once():
    """A logon has the session it opened and the session it was asked from. When a
    service of the system starts another, both are the same: that is one edge."""
    def logon(**sessions) -> list[dict]:
        return superset.edges_from_events([{
            "car_object": "authentication", "car_action": "success", "guid": "A1", "source_host": "H", "timestamp": "t",
            "_native": sessions}])
    [one] = logon(target_session_guid="S1", target_session_link="heuristic",
                  subject_session_guid="S1", subject_session_link="heuristic")
    assert (one["target_guid"], one["confidence"]) == ("S1", "heuristic")
    two = logon(target_session_guid="S2", target_session_link="definitive",
                subject_session_guid="S1", subject_session_link="heuristic")
    assert [(e["target_guid"], e["confidence"]) for e in two] == [("S2", "definitive"), ("S1", "heuristic")]
    assert [e["target_guid"] for e in logon(subject_session_guid="S1", subject_session_link="heuristic")] == ["S1"]
