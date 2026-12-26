"""Nothing goes into `main` that CI has not passed, and nothing that CI checks stands beside that.

GitHub refuses a merge until `all_green` has passed: the rule is .github/rulesets/ci-has-to-pass.json, and the job
`rules` fails when GitHub does not hold to it. `all_green` is only as good as what it waits for, so this holds ci.yml
to that: it waits for every job, and no other workflow checks a pull request."""
from __future__ import annotations

import glob
import json
import os

import yaml

from go_engine import _REPO

WORKFLOWS = os.path.join(_REPO, ".github", "workflows")
AFTER = {"verdict", "all_green", "release"}                       # what comes after the jobs that check something
PLANNED = "needs.changes.outputs.run == 'true'"


def _workflow(name: str) -> dict:
    with open(os.path.join(WORKFLOWS, name), encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def test_all_green_waits_for_every_job():
    jobs = _workflow("ci.yml")["jobs"]
    verdict = jobs["verdict"]
    checks = {name: job for name, job in jobs.items() if name not in AFTER}
    assert sorted(verdict["needs"]) == sorted(checks) and verdict["if"] == jobs["all_green"]["if"] == "${{ always() }}"
    assert jobs["all_green"]["needs"] == ["verdict"] and verdict["with"]["results"] == "${{ toJSON(needs) }}"
    # a job may be left out only where the plan says so, and then the verdict knows which one
    planned = [name for name, job in checks.items() if "if" in job]
    assert all(checks[name]["if"] == PLANNED for name in planned)
    assert f"run == 'false' && '{' '.join(planned)}' ||" in verdict["with"]["not-needed"]
    assert not [name for name, job in checks.items() if "continue-on-error" in json.dumps(job)]


def test_no_other_workflow_checks_a_pull_request():
    on = {os.path.basename(path): _workflow(path)[True] for path in glob.glob(os.path.join(WORKFLOWS, "*.yml"))}     # YAML 1.1 reads `on` as true
    # one that only its own file starts is on trial there, and says nothing about the rest
    tried = [name for name, events in on.items() if (events.get("pull_request") or {}).get("paths") == [f".github/workflows/{name}"]]
    assert [name for name, events in on.items() if {"pull_request", "pull_request_target"} & {*events} and name not in tried] == ["ci.yml"]


def test_the_rule_asks_for_all_green_and_exempts_nobody():
    with open(os.path.join(_REPO, ".github", "rulesets", "ci-has-to-pass.json"), encoding="utf-8") as fh:
        rule = json.load(fh)
    assert (rule["target"], rule["enforcement"], rule["bypass_actors"]) == ("branch", "active", [])
    assert rule["conditions"]["ref_name"] == {"include": ["~DEFAULT_BRANCH"], "exclude": []}
    (checks,) = [one["parameters"] for one in rule["rules"] if one["type"] == "required_status_checks"]
    # 15368 is GitHub Actions: no other app can say it. Strict: what is tested is what `main` will have
    assert checks["required_status_checks"] == [{"context": _workflow("ci.yml")["jobs"]["all_green"]["name"], "integration_id": 15368}]
    assert checks["strict_required_status_checks_policy"] is True
