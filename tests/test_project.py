"""The files around the code: Terraform, the action, the rename."""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import hcl2
import pytest
import yaml
from conftest import SCENARIOS

ROOT = Path(__file__).resolve().parents[1]
GUARDRAILS = ROOT / "terraform" / "2-guardrails"


@pytest.mark.parametrize("path", sorted((ROOT / "terraform").rglob("*.tf")), ids=lambda p: p.name)
def test_terraform_parses(path):
    """Syntax only. `terraform validate` needs the AWS provider, so CI does that."""
    with path.open() as file:
        assert hcl2.load(file)


def test_the_sandbox_has_what_the_plan_asks_for():
    policies = (GUARDRAILS / "policies.tf").read_text()
    assert policies.count('"SERVICE_CONTROL_POLICY"\n') == 3
    assert policies.count('"RESOURCE_CONTROL_POLICY"\n') == 1


def test_agent_role_may_try_every_scenario():
    """If the role itself lacked a permission, no guardrail would be tested."""
    roles = (GUARDRAILS / "roles.tf").read_text()
    agent = roles.split('resource "aws_iam_role_policy" "agent"')[1].split("# --- The operator")[0]
    for scenario in SCENARIOS.values():
        assert f'"{scenario.action}"' in agent, scenario.id


def test_operator_may_make_every_undo_and_canary_call():
    roles = (GUARDRAILS / "roles.tf").read_text()
    operator = roles.split('"operator" {')[2].split("# --- The outside account")[0]
    canaries = (ROOT / "src/guardrailcheck/canaries.py").read_text()
    calls = set(re.findall(r"\b(?:s3|trail|iam|kms|ebs|ec2|guardduty)\.([a-z_]+)\(", canaries))
    calls |= {step.operation for s in SCENARIOS.values() for step in s.undo.steps}
    calls -= {"get_paginator", "get_waiter", "head_bucket", "delete_trail"}
    allowed = {a.split(":")[1].lower() for a in re.findall(r'"(\w+:\w+)"', operator)}
    missing = {c for c in calls if c.replace("_", "") not in allowed}
    assert missing == set()


def test_action_and_workflows_are_valid_yaml():
    action = yaml.safe_load((ROOT / "action.yml").read_text())
    assert action["runs"]["using"] == "composite"
    for path in [*(ROOT / ".github").rglob("*.yml"), *(ROOT / "examples").glob("*.y*ml")]:
        assert yaml.safe_load(path.read_text())


def test_nobody_is_told_to_install_the_other_package():
    """The tool is not on PyPI, so that name there would be someone else's package."""
    for path in [ROOT / "README.md", ROOT / "action.yml"]:
        assert not re.search(r"pip install (-\S+ )*guardrailcheck", path.read_text())


def test_rename_changes_every_mention(tmp_path):
    copy = tmp_path / "copy"
    # Also what a used sandbox leaves behind: provider binaries and saved plans.
    ignore = shutil.ignore_patterns(
        ".git", ".venv", "__pycache__", "*.egg-info", ".*_cache", ".terraform", "*.tfplan"
    )
    shutil.copytree(ROOT, copy, ignore=ignore)
    # The records of a sandbox already built keep the old name, so they are not in the count.
    for pattern in ("*.tfstate*", "*.tfvars", "plan.txt"):
        for path in copy.rglob(pattern):
            path.unlink()
    for path in [
        *copy.glob("report*.json"),
        *copy.glob("report*.md"),
        copy / "guardrailcheck.yaml",
    ]:
        path.unlink(missing_ok=True)
    subprocess.run([sys.executable, copy / "scripts/rename.py", "newname"], check=True)
    left = [p for p in copy.rglob("*") if p.is_file() and "guardrailcheck" in p.read_text()]
    assert left == []
    assert not [p for p in copy.rglob("*guardrailcheck*")]
    done = subprocess.run(
        [sys.executable, "-m", "newname", "plan", "--config", "examples/newname.yaml"],
        cwd=copy,
        env=os.environ | {"PYTHONPATH": str(copy / "src")},
        capture_output=True,
        text=True,
    )
    assert done.returncode == 0, done.stderr
    assert "newname-test-agent" in done.stdout
