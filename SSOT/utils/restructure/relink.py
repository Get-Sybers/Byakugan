"""Repair relative Markdown links broken by the folder move.

For every relative link that no longer resolves, work out what it pointed at in
the old layout (from the file's old location), map that through the move, and
rewrite the link relative to the file's new location. Links that still resolve
are left alone.
Usage: python relink.py [--dry]
"""
import os, re, subprocess, sys

DRY = "--dry" in sys.argv
MOVES = [("SSOT/model/", "model/"), ("SSOT/utils/e2e_elastic.py", "scripts/e2e_elastic.py")]  # (new, old)

def to_old(p):
    for new, old in MOVES:
        if p == new.rstrip("/") or p.startswith(new):
            return old + p[len(new):] if new.endswith("/") else old
    return p

def to_new(p):
    for new, old in MOVES:
        if p == old.rstrip("/"):
            return new.rstrip("/")
        if old.endswith("/") and p.startswith(old):
            return new + p[len(old):]
        if p == old:
            return new
    return p

LINK = re.compile(r"(\]\()([^)\s]+)(\))")
files = [f for f in subprocess.check_output(["git", "ls-files", "*.md"], text=True).split("\n")
         if f and not f.startswith(("docs/standards/", "SSOT/model/schema/vendor/", "SSOT/model/sources/car/", "SSOT/model/sources/forensicartifacts/"))]
fixed = 0; unresolved = []
for f in files:
    text = open(f, encoding="utf-8").read()
    old_src = to_old(f)
    def repl(m):
        global fixed
        target = m.group(2)
        if re.match(r"[a-zA-Z][a-zA-Z0-9+.-]*:", target) or target.startswith(("#", "/")):
            return m.group(0)
        path, sep, frag = target.partition("#")
        if not path:
            return m.group(0)
        now = os.path.normpath(os.path.join(os.path.dirname(f), path))
        if os.path.exists(now):
            return m.group(0)
        was = os.path.normpath(os.path.join(os.path.dirname(old_src), path))
        new_target = to_new(was)
        if not os.path.exists(new_target):
            unresolved.append((f, target)); return m.group(0)
        rel = os.path.relpath(new_target, os.path.dirname(f) or ".")
        if path.endswith("/") and not rel.endswith("/"):
            rel += "/"
        fixed += 1
        return m.group(1) + rel + sep + frag + m.group(3)
    new_text = LINK.sub(repl, text)
    if new_text != text and not DRY:
        open(f, "w", encoding="utf-8").write(new_text)
print(f"{'would fix' if DRY else 'fixed'} {fixed} links; unresolved: {len(unresolved)}")
for u in unresolved: print("   ", u)
