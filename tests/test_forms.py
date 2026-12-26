"""How a value is written is in the schema (SSOT/model/car/types.yaml), and the build holds it to every target.

Each rule is tried on a copy of the schema with one mistake in it. What each form does to a value is in
SSOT/fixtures/forms.yaml, which the engine (go/internal/carmodel) and the tools (tests/test_tree.py) are held to."""

import pytest

from SSOT.utils.generator import build, forms
from test_schema import _broken_copy, _model

TYPES, REGISTRY, PROCESS = "car/types.yaml", "car/objects/registry.yaml", "car/objects/process.yaml"
MD5 = "5eb63bbbe01eeed093cb22bb8f5acdc3"


@pytest.mark.parametrize("module, old, new, found", [
    # a type keeps to itself: its examples are of its form, and it says nothing that nobody reads
    (TYPES, f"    - value: {MD5}\n", f"    - value: {MD5.upper()}\n", [f"type md5: the example {MD5.upper()} is not in its form"]),
    (TYPES, "    pattern: ^[0-9a-f]{32}$\n", "    pattern: ^[0-9a-f]{33}$\n",
     [f"type md5: the example {MD5} is not in its form"]),
    (TYPES, "    pattern: ^[0-9a-f]{32}$\n", "    pattern: ^[0-9a-f{32}$\n",
     ["type md5: ^[0-9a-f{32}$ is not a pattern: unterminated character set at position 1"]),
    (TYPES, f"    examples:\n    - value: {MD5}\n", "", ["type md5: a type has a description, and examples in its form"]),
    (TYPES, "      dash: ':'\n", "      dashes: ':'\n", ["type mac_address: annotation `dashes` is not in the vocabulary for a type"]),
    (TYPES, "      read_as: address\n", "      read_as: number\n", ["type ip_address: `read_as` is address"]),
    # one way to write a word is one word
    (TYPES, "        aliases: [RegQword, REG_QWORD_LITTLE_ENDIAN]\n", "        aliases: [RegDword, REG_QWORD_LITTLE_ENDIAN]\n",
     ["RegistryValueType: regdword is two words of it"]),
    # a field's examples are of its range, whatever that is
    (REGISTRY, "        - value: REG_BINARY\n", "        - value: binary\n", ["Registry.type: the example binary is not of its range, RegistryValueType"]),
    (PROCESS, "        - value: '738'\n        range: integer\n        annotations:\n          ecs_field: process.pid\n",
     "        - value: 738 (bash)\n        range: integer\n        annotations:\n          ecs_field: process.pid\n",
     ["Process.pid: the example 738 (bash) is not of its range, integer"]),
    # a column has one form, whatever the object: the rules and the engine name columns, not objects
    (PROCESS, "        range: user_id\n", "        range: sid\n",
     ["Process.uid: it is sid here and user_id on another object: a column has one form", "Process.uid: the example 509 is not of its range, sid"]),
    # Elasticsearch: an address is a field that holds one
    (PROCESS, "          ecs_field: process.working_directory\n", "          ecs_field: process.working_directory\n          es_type: ip\n",
     ["Process.current_working_directory: its `es_type` is ip, so its `range` is an address"]),
    # STIX: the build writes each example as the export does, and asks OASIS's schemas
    (TYPES, "        annotations:\n          stix_value: HKEY_LOCAL_MACHINE\n", "",
     ["Registry.key: STIX refuses HKLM\\SYSTEM\\CurrentControlSet\\services\\RpcSs as the key of a windows-registry-key"]),
    (TYPES, "      untrusted:\n        aliases: [S-1-16-0]\n        annotations:\n          stix_native: true\n",
     "      untrusted:\n        aliases: [S-1-16-0]\n",
     ["Process.integrity_level: process:extensions.windows-process-ext.integrity_level is one of low, medium, high, system, "
      "and untrusted is not: a word is another there (`stix_value`), or STIX has none for it (`stix_native`)"]),
    (TYPES, "          stix_value: REG_FULL_RESOURCE_DESCRIPTION\n", "          stix_value: REG_FULL_RESOURCE\n",
     ["Registry.type: windows-registry-key:values[0].data_type is one of "]),
])
def test_a_mistake_is_found_and_named(tmp_path, module, old, new, found):
    said = _broken_copy(tmp_path, module, old, new)
    assert len(said) == len(found) and all(line.startswith(want) for line, want in zip(said, found, strict=True)), said


def test_every_way_to_write_a_value_that_a_target_has_of_its_own_is_said_in_the_schema():
    """What the loader, the export and the engine once had in their code: the schema's word for each."""
    model = _model()
    of = forms.by_column(model)
    assert (of["md5_hash"], of["sha1_hash"], of["sha256_hash"]) == ("md5", "sha1", "sha256")
    assert model.forms["registry_key"]["starts"]["hkey_local_machine"] == "HKLM"
    assert build.projection_object(model, "http")["derived"] == [
        {"ecs": "http.request.method", "from": "car_action",
         "values": {"get": "GET", "post": "POST", "put": "PUT", "tunnel": "CONNECT"}}]
    [environment] = [f for f in build.projection_object(model, "process")["fields"] if f["car"] == "env_vars"]
    assert environment["separator"] == "\n"
