"""Session setup for the Python tools.

The tools are modules named by their path (`SSOT.utils.stix_export.stix`,
`elastic.loader.load`), found from the repository's root. pytest puts the root
on its own path (pyproject.toml, `pythonpath`); this puts it on the path of
every process a test starts, wherever pytest was started from: the Go command
starts the tools with `python -m`, and so do some tests.
"""
import os

_REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
os.environ["PYTHONPATH"] = os.pathsep.join(p for p in (_REPO, os.environ.get("PYTHONPATH")) if p)
