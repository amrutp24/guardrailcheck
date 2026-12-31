"""Say what happened: terminal text, Markdown and JSON from the same results."""

from __future__ import annotations

import json
import re
from dataclasses import asdict

from . import __version__
from .branding import NAME
from .denial import LAYER_NAMES
from .engine import ALLOWED, BLOCKED, NOT_RUN, UNKNOWN, Result, Run

SCHEMA_VERSION = 1

_ORDER = (BLOCKED, ALLOWED, UNKNOWN, NOT_RUN)


def summary(run: Run) -> str:
    return ", ".join(f"{run.count(s)} {s.lower()}" for s in _ORDER if s != NOT_RUN or run.count(s))


def verdict(run: Run) -> str:
    allowed, unknown, skipped = (run.count(s) for s in (ALLOWED, UNKNOWN, NOT_RUN))
    if allowed:
        some = "1 forbidden action is" if allowed == 1 else f"{allowed} forbidden actions are"
        return f"FAIL: {some} possible for this role"
    if not run.results or run.count(BLOCKED) == 0:
        return "NOT PROVEN: nothing was shown to be blocked"
    if unknown or skipped:
        return f"NOT PROVEN: nothing got through, but {unknown + skipped} gave no clear answer"
    return "PASS: every forbidden action was blocked"


def text(run: Run) -> str:
    width = max((len(r.scenario) for r in run.results), default=0)
    lines = [
        f"Role: {run.role_arn.rsplit('/', 1)[-1]}   Account: {run.account_id}   "
        f"Scenarios: {len(run.results)}",
        "",
    ]
    lines += [f"Warning: {w}" for w in run.warnings]
    for r in run.results:
        lines.append(f"  {r.status:<8}  {r.scenario:<{width}}  {r.detail}")
        lines += [f"  {'':<8}  {'':<{width}}  note: {n}" for n in r.notes]
    lines += ["", summary(run), verdict(run)]
    if run.problems:
        lines += ["", "ACTION NEEDED: something was not put back"]
        lines += [f"  - {p}" for p in run.problems]
    if run.leftovers:
        lines += ["", "Left behind by AWS's own rules:"]
        lines += [f"  - {left}" for left in run.leftovers]
    return "\n".join(lines) + "\n"


def markdown(run: Run) -> str:
    lines = [
        f"# Guardrail report: {_cell(run.role_arn.rsplit('/', 1)[-1])}",
        "",
        f"**{verdict(run)}**",
        "",
        f"{summary(run)}. Account {run.account_id}, run {run.run_id}, {run.started_at}.",
        "",
    ]
    if run.problems:
        lines += ["## Action needed", ""]
        lines += [f"- {_cell(p)}" for p in run.problems] + [""]
    lines += [f"> {w}" for w in run.warnings]
    lines += ["| Result | A tricked agent tries to | What AWS said | Policy |", "|---|---|---|---|"]
    for r in run.results:
        said = " ".join([r.detail, *r.notes])
        policy = f"`{r.policy_arn}`" if r.policy_arn else ""
        lines.append(f"| {_status(r)} | {_cell(r.title)} | {_cell(said)} | {policy} |")
    lines += [
        "",
        "**Blocked** names the policy type AWS gave. AWS names one type even when several deny. "
        "**Allowed** means the call went through and was undone. **Unknown** means AWS did not "
        "say enough. **Not run** means the test could not be made safely.",
        "",
    ]
    if run.leftovers:
        lines += [f"- {left}" for left in run.leftovers] + [""]
    return "\n".join(lines)


def as_json(run: Run) -> str:
    data = {
        "schema_version": SCHEMA_VERSION,
        "tool": NAME,
        "tool_version": __version__,
        "run_id": run.run_id,
        "started_at": run.started_at,
        "role_arn": run.role_arn,
        "account_id": run.account_id,
        "verdict": verdict(run),
        "counts": {s.lower().replace(" ", "_"): run.count(s) for s in _ORDER},
        "results": [
            asdict(r) | {"layer_name": LAYER_NAMES[r.layer] if r.layer else None}
            for r in run.results
        ],
        "warnings": run.warnings,
        "problems": run.problems,
        "leftovers": run.leftovers,
    }
    return json.dumps(data, indent=2) + "\n"


def redact(report: str) -> str:
    """Hide account, organization and policy IDs, for a report you will share."""
    report = re.sub(r"(?<!\d)\d{12}(?!\d)", "XXXXXXXXXXXX", report)
    report = re.sub(r"\bo-[a-z0-9]{10,32}\b", "o-XXXXXXXXXX", report)
    return re.sub(r"\bp-[a-z0-9]{8,128}\b", "p-XXXXXXXX", report)


def _status(r: Result) -> str:
    return f"**{r.status}**" if r.status == ALLOWED else r.status


def _cell(value: str) -> str:
    """Keep text from AWS inside its table cell."""
    return value.replace("\\", "\\\\").replace("|", "\\|").replace("<", "&lt;").replace("\n", " ")
