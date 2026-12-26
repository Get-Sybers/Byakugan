"""Every relationship the engine can write: its two ends, its verb, and whether ATT&CK has it.

The rules are SSOT/model/relationships/cascade_relationships.yml and relationships.yml. The schema says
which objects are at the ends of an edge that has a name (rules.yaml), and which of ATT&CK's data elements
an object is (`attack_elements`). relationship_pages.py makes a page of this, and schema_gen.py the schema
that a STIX relationship is held to.
"""

from __future__ import annotations

from typing import NamedTuple

from SSOT.utils.generator import build_data_model, rule_files

PROCESS, ACCOUNT = "process", "user_account"
# the verb of a rule whose edge has the verb of the row that is missing its owner
OF_THE_ROW = "spoke_owner"


class Edge(NamedTuple):
    source: str
    verb: str
    target: str


class Edges:
    """The edges, over the model (build.Model)."""

    def __init__(self, model):
        self.model = model
        self.cascade = model.rules.docs[rule_files.CASCADE]
        self.derived = model.rules.docs[rule_files.RELATIONSHIPS]["derived"]
        # ATT&CK's, as (data element, verb, data element)
        self.catalogue = {(r["source"], r["relationship"], r["target"]) for r in build_data_model.build_superset()[1]}

    def in_attack(self, edge: Edge) -> bool:
        """Whether ATT&CK has this relationship between these two things. When it does not, the verb is
        still one of ATT&CK's, and the two ends say more than its data elements do."""
        ends = self.model.attack_elements
        return any((s, edge.verb, t) in self.catalogue for s in ends(edge.source) for t in ends(edge.target))

    def facts(self, key: str) -> dict[str, list[str]]:
        """What an edge carries that is a fact of neither end, and where it is read."""
        return self.cascade["association_properties"].get(key, {})

    def owned(self) -> list[tuple[str, Edge]]:
        """From a process to each row it owns, by the row's action."""
        return [(action, Edge(PROCESS, self.cascade["spoke_owner"][obj][action], obj))
                for obj in self.model.objects if obj != PROCESS for action in self.model.actions(obj)]

    def named(self) -> dict[str, list[Edge]]:
        """The edges the engine has a name for."""
        ends = self.model.rules.edges
        return {name: [Edge(source, verb, target) for source in ends[name]["edge_from"] for target in ends[name]["edge_to"]]
                for name, verb in self.cascade["edges"].items()}

    def linked(self) -> dict[str, Edge]:
        """Between two rows that share an identity, by the rule."""
        return {rule["name"]: Edge(rule["source"], rule["relationship"], rule["target"]) for rule in self.derived["links"]}

    def of_accounts(self) -> dict[str, Edge]:
        """From an account to a row, or to the account it acted on, by the rule."""
        return {rule["name"]: Edge(ACCOUNT, rule["relationship"], ACCOUNT if "target_source" in rule else rule["on"].split("/")[0])
                for rule in self.derived["actors"]}

    def reconstructed(self) -> dict[str, Edge | None]:
        """With a node that no record shows, by the rule. None when the verb and the other end are those of
        any row that a process owns."""
        out: dict[str, Edge | None] = {}
        for rule in self.derived["reconstruct"]:
            row = rule["on"].split("/")[0]
            if rule["relationship"] == OF_THE_ROW:
                out[rule["name"]] = None
            elif rule.get("end", "source") == "source":
                out[rule["name"]] = Edge(rule["node"], rule["relationship"], row)
            else:
                out[rule["name"]] = Edge(rule.get("observed", {}).get("object", row), rule["relationship"], rule["node"])
        return out

    def all(self) -> list[Edge]:
        """Every one of them, once."""
        found = [edge for _, edge in self.owned()] + [edge for edges in self.named().values() for edge in edges]
        found += [*self.linked().values(), *self.of_accounts().values(), *filter(None, self.reconstructed().values())]
        return list(dict.fromkeys(found))
