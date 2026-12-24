"""Rewrite repo-relative references to the moved model tree: model/<known> -> SSOT/model/<known>.

Only touches a reference that starts a path (not one preceded by a path
character), so published URLs such as .../main/model/schema/... are left alone.
Usage: python repath.py [--docs] [--dry]
"""
import os, re, subprocess, sys

DOCS = "--docs" in sys.argv
DRY = "--dry" in sys.argv
ONLY = set(sys.argv[sys.argv.index("--only") + 1].split(",")) if "--only" in sys.argv else None
KNOWN = r"(?:schema|car|superset|relationships|spindle|projection|stix|sources|generate\.py|ingest_|README)"
PAT = re.compile(r"(?<![A-Za-z0-9_./-])model/(?=" + KNOWN + ")")

SKIP_PREFIX = (
    "docs/standards/", "SSOT/model/schema/vendor/", "SSOT/model/sources/attack-datasources/",
    "SSOT/model/sources/car/", "SSOT/model/sources/forensicartifacts/",
    # generated: rewritten by the generators, not by hand
    "SSOT/model/car/", "SSOT/model/superset/", "SSOT/model/relationships/", "SSOT/model/spindle/",
    "SSOT/model/schema/classes/", "SSOT/model/schema/profiles/", "SSOT/model/schema/mappings/",
    "SSOT/model/schema/wire/", "SSOT/model/schema/vocab/", "SSOT/model/schema/enrichment/",
    "elastic/templates/", "elastic/dashboards/",
)
SKIP_FILES = {
    ".gitmodules",                                             # submodule NAMES are identifiers
    "SSOT/model/schema/conformance.json", "SSOT/model/schema/constants.yaml",
    "go/internal/ir/ir.json", "go/l1physical/schema.sql",      # generated
    "SSOT/model/schema/extensions/dxdfir-evidence.schema.json",  # published wire schema: keep byte-identical
}
# lines that are part of a published URL split over two string literals
SKIP_LINE = re.compile(r'"model/schema/extensions/dxdfir-evidence\.schema\.json"\)')

files = [f for f in subprocess.check_output(["git", "ls-files"], text=True).split("\n") if f]
total = 0; touched = []
for f in files:
    is_doc = f.endswith(".md") or f.startswith("docs/")
    if is_doc != DOCS:
        continue
    if ONLY is not None and f not in ONLY:
        continue
    if f in SKIP_FILES or f.startswith(SKIP_PREFIX) or os.path.islink(f):
        continue
    try:
        text = open(f, encoding="utf-8").read()
    except (UnicodeDecodeError, IsADirectoryError, FileNotFoundError):
        continue
    out = []; n = 0
    for line in text.split("\n"):
        if SKIP_LINE.search(line):
            out.append(line); continue
        new, k = PAT.subn("SSOT/model/", line)
        n += k; out.append(new)
    if n:
        total += n; touched.append((n, f))
        if not DRY:
            open(f, "w", encoding="utf-8").write("\n".join(out))
print(f"{'would rewrite' if DRY else 'rewrote'} {total} references in {len(touched)} files")
for n, f in sorted(touched, reverse=True)[:60]:
    print(f"  {n:4}  {f}")
