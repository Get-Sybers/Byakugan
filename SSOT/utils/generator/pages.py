"""What the generated pages in docs/ are made with: Markdown tables, and a writer that can also check.

Only people read these pages. Each is made from the model by a module of its own: model_pages.py for the
layers and the rows (docs/datamodel/), evidence_pages.py for what goes in (docs/ingest-sources/), and
relationship_pages.py for the relationships and for what MITRE's models have (docs/authoritative-sources/).
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterable

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))


def code(*names: str) -> str:
    return ", ".join(f"`{name}`" for name in names)


def listed(names: list[str]) -> str:
    """The names as a sentence has them: a, b and c."""
    return " and ".join(filter(None, (", ".join(names[:-1]), names[-1]))) if names else ""


def table(head: str, rows: Iterable[Iterable[str]]) -> str:
    """A Markdown table; a cell's bars and line ends are its own no longer, and what is in angle brackets is text."""
    def cell(text: str) -> str:
        # what is in backticks is written as it is
        shown = "".join(part if i % 2 else re.sub(r"<(?!https?:)", "&lt;", part) for i, part in enumerate(re.split(r"(`[^`]*`)", text)))
        return " " + " ".join(shown.replace("|", "\\|").split()) + " " if text else " "

    lines = [head.split(" | "), ["---" for _ in head.split(" | ")], *rows]
    return "\n".join("|" + "|".join(map(cell, row)) + "|" for row in lines)


def page(title: str, module: str, *parts: str) -> str:
    """A page, with the module that makes it in its first lines."""
    made = f"<!-- Made by python -m SSOT.utils.generator.{module}. Do not edit: the next run writes over it. -->"
    return "\n\n".join([f"# {title}", made, *parts]) + "\n"


def write(pages: dict[str, str], module: str, check: bool) -> list[str]:
    """Write the pages, {path below the repository's root: text}, or with `check` say which are out of step."""
    stale = []
    for rel, text in pages.items():
        path = os.path.join(ROOT, rel)
        have = open(path, encoding="utf-8").read() if os.path.isfile(path) else None
        if have == text:
            continue
        if check:
            stale.append(f"{rel}: out of step; run python -m SSOT.utils.generator.{module}")
            continue
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        print("wrote", rel)
    return stale
