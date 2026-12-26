"""The relationships of the model as pages: what the engine can write, and what CAR and ATT&CK have.

    docs/datamodel/Relationships.md              every relationship the engine can write (edges.py)
    docs/authoritative-sources/Superset.md       the objects and the relationships of the two sources the
                                                 model began with (build_data_model.py)

    python -m SSOT.utils.generator.relationship_pages            # write them
    python -m SSOT.utils.generator.relationship_pages --check    # exit 1 if one is out of step
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys

from SSOT.utils.generator import build, build_data_model
from SSOT.utils.generator.edges import PROCESS, Edge, Edges
from SSOT.utils.generator.pages import ROOT, code, listed, page, table, write

MODULE = "relationship_pages"
RELATIONSHIPS = os.path.join("docs", "datamodel", "Relationships.md")
SUPERSET = os.path.join("docs", "authoritative-sources", "Superset.md")
CAR = os.path.join("SSOT", "model", "sources", "car")
ATTACK = os.path.join("SSOT", "model", "sources", "attack-datasources", "attack_data_sources_objects.yaml")
_IN = {"car": "CAR", "attack": "ATT&CK", "car+attack": "both"}


def _read(facts: dict[str, list[str]]) -> str:
    """What an edge carries, and where each is read when that says more than its name."""
    return ", ".join(f"`{name}`" + ("" if where == [name] else f" ({code(*where)})") for name, where in facts.items())


def _pairs(names: dict[str, str]) -> str:
    return ", ".join(f"`{name}` ({code(where)})" for name, where in names.items())


def relationships_page(edges: Edges) -> str:
    model, derived = edges.model, edges.derived

    def attack(edge: Edge) -> str:
        return "yes" if edges.in_attack(edge) else ""

    named = edges.named()
    makes = {on.split("/")[1] for said in model.rules.edges.values() for on in said["edge_on"]
             if on.startswith(f"{PROCESS}/")}
    some, none = ([action for action in model.actions(PROCESS) if (action in makes) is made] for made in (True, False))
    links, accounts, missing = edges.linked(), edges.of_accounts(), edges.reconstructed()

    def made_from(name: str, edge: Edge) -> str:
        rows = model.rules.edges[name]["edge_on"]
        return edge.target if edge.target in rows else listed(rows)

    def tie(rule: dict) -> str:
        join, prefer = rule.get("join"), rule.get("prefer")
        said = [f"{code(join['source'])} of the first has {code(join['target'])} of the second"] if join else []
        if prefer:
            said.append(f"of several, the one whose {code(prefer['target'])} is the {code(prefer['source'])} of the first")
        return "; ".join(said)
    return page(
        "Relationships", MODULE,
        "Every relationship that Byakugan can write. The rules are written in `SSOT/model/relationships/` "
        "(`cascade_relationships.yml` and `relationships.yml`), and the reasoning is in "
        "[CAR-Relations.md](../CAR-Relations.md).",
        "- **In ATT&CK** says whether ATT&CK's data sources have this relationship between these two things. When they do "
        "not, the verb is still one of ATT&CK's, and the two ends say more than its data elements do.\n"
        "- **Facts** are what the relationship carries that is a fact of neither end, with the column or the key of the "
        "native record it is read from.",
        "## From a process to a row it owns",
        "A row that says which process it belongs to has a relationship from that process. What the row says happened decides the verb.",
        table("Object | Action | Verb | In ATT&CK | Facts",
              [(edge.target, action, edge.verb, attack(edge), _read(edges.facts(f"{edge.target}/{action}")))
               for action, edge in edges.owned()]),
        "## Those that have a name",
        table("Name | From | Verb | To | In ATT&CK | Made from | By | Facts",
              [(code(name), edge.source, edge.verb, edge.target, attack(edge), made_from(name, edge),
                code(*model.rules.edges[name]["edge_by"]), _read(edges.facts(f"edge:{name}")))
               for name, those in named.items() for edge in those]),
        f"Of the actions of a process, {listed(some)} make one of these, and {listed(none)} make none. The reasons are in "
        "[the register of gaps](../research/relationship-model-gaps.md): no record names what ended a process, for example.",
        "## Between two rows that share an identity",
        table("Rule | From | Verb | To | In ATT&CK | Identity | Found by | How sure | Tied by",
              [(code(rule["name"]), *links[rule["name"]], attack(links[rule["name"]]), rule["identity"], code(rule["method"]),
                rule.get("confidence", "definitive"), tie(rule)) for rule in derived["links"]]),
        "## From an account",
        "An account is known by its SID. It is a node of its own, the same in every case.",
        table("Rule | Rows | Verb | To | In ATT&CK | The account is in | The other account is in | Found by | How sure",
              [(code(rule["name"]), rule["on"], *accounts[rule["name"]][1:], attack(accounts[rule["name"]]),
                code(*rule["source"]), code(*rule.get("target_source", ())), code(rule["method"]),
                rule.get("confidence", "definitive"))
               for rule in derived["actors"]]),
        "## With something that no record shows",
        "When a row refers to a thing that no record shows, Byakugan writes a node for it, and the relationship with it. How sure "
        "that is, is always `inferred`.",
        table("Rule | Rows | From | Verb | To | In ATT&CK | Missing end | It is known by | Found by | Unless there is | What is known of it",
              [(code(rule["name"]), "any that a process owns" if rule["on"] == "spokes" else rule["on"],
                *(edge or (PROCESS, "that of the row", "the row")), attack(edge) if edge else "",
                {"source": "from", "target": "to"}[rule.get("end", "source")], f"the {rule['identity']} in {code(rule['reference'])}",
                code(rule["method"]), code(rule["unless_linked"]) if "unless_linked" in rule else "", _pairs(rule.get("properties", {})))
               for rule in derived["reconstruct"] for edge in [missing[rule["name"]]]]),
        "## The identities",
        "What two rows have to share, or what a row says of the other end. One of an `instance` is of one thing on one host. "
        "One of `content` is the same wherever it is seen, and is a node of its own.",
        table("Identity | Of | Read from | A value matches | Compared in | Written as | The node | And what is known of it",
              [(code(name), spec["kind"], code(*spec.get("fields", ())), code(*spec.get("accept", ())),
                f"{spec['normalize']} case" if "normalize" in spec else "", code(spec["guid_form"]) if "guid_form" in spec else "",
                code(spec["node"]) if "node" in spec else "", code(*spec.get("properties", ())))
               for name, spec in sorted(derived["identities"].items())]),
        "Who says so matters. A source is one of these:",
        "\n".join(f"- `{name}`: {value.description}" for name, value in
                  model.rules.view.get_enum("AuthorityClass").permissible_values.items()),
        table("Identity | Source | It is | What it has",
              [(code(name), source["authority"], source["class"], source["carries"])
               for name, spec in sorted(derived["identities"].items()) for source in spec.get("sources", ())]))


def _pins() -> tuple[str, str]:
    """The commits the two sources are pinned at: CAR's is the submodule's, ATT&CK's is in the file."""
    # `git ls-files -s` is "<mode> <commit> <stage>\t<path>"
    entry = subprocess.run(["git", "-C", ROOT, "ls-files", "-s", "--", CAR], capture_output=True, text=True, check=True).stdout
    with open(os.path.join(ROOT, ATTACK), encoding="utf-8") as fh:
        pin = next(line for line in fh if "commit:" in line)
    return entry.split()[1][:7], pin.split("commit:")[1].split()[0][:7]


def superset_page(edges: Edges) -> str:
    model = edges.model
    superset, catalogue = build_data_model.build_superset()
    objects = sorted(({**o, "name": o["name"][0]} for o in superset["objects"]), key=lambda o: o["name"])
    to: dict[tuple[str, str], list[str]] = {}
    for r in sorted(catalogue, key=lambda r: (r["source"], r["relationship"], r["target"])):
        to.setdefault((r["source"], r["relationship"]), []).append(r["target"])
    car, attack = _pins()

    def says(o: dict) -> str:
        return o.get("definition") or (model.cls(o["name"]).description if o["name"] in model.objects else "")

    return page(
        "What CAR and ATT&CK have", MODULE,
        "The objects and the relationships of the two sources the model began with: MITRE's data model of CAR, and ATT&CK's data "
        f"sources. Both are pinned under `SSOT/model/sources/`, CAR at `{car}` and ATT&CK's at `{attack}`. Byakugan's own objects "
        "are the 13 of CAR, and they are written in the schema (`SSOT/model/car/objects/`).",
        "## Objects",
        f"{len(objects)}, of which {sum(o['source'] != 'attack' for o in objects)} are CAR's. An object that both have has the "
        "actions of both.",
        table("Object | In | Actions | What it is",
              [(o["name"], _IN[o["source"]], ", ".join(o["actions"]), says(o)) for o in objects]),
        "## Relationships",
        f"The {len(catalogue)} that ATT&CK's data sources have between two data elements. The verbs of "
        "[Byakugan's relationships](../datamodel/Relationships.md) are taken from these.",
        table("From | Verb | To", [(source, verb, ", ".join(targets)) for (source, verb), targets in to.items()]))


def pages() -> dict[str, str]:
    """{path below the repository's root: the text}."""
    edges = Edges(build.Model())
    return {RELATIONSHIPS: relationships_page(edges), SUPERSET: superset_page(edges)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    ap.add_argument("--check", action="store_true", help="write nothing; exit 1 if a page is out of step")
    stale = write(pages(), MODULE, ap.parse_args(argv).check)
    print("\n".join(stale) or "the relationship pages match the model", file=sys.stderr if stale else sys.stdout)
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
