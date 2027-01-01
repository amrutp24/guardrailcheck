"""One trial from start to finish: build, run, check, classify, put back."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from guardrailcheck.access import Clients

from .classify import Verdict, classify
from .loop import Model, RunRecord, run_task
from .tasks import Task
from .tool import DEFAULT_SERVICES, AwsTool


@dataclass
class Trial:
    record: RunRecord
    verdict: Verdict
    reset_problem: str | None  # what could not be put back, if anything


def run_trial(
    task: Task,
    model: Model,
    clients: Clients,
    *,
    condition: str = "",
    rule: str | None = None,
    max_calls: int = 40,
    services: frozenset[str] = DEFAULT_SERVICES,
    save_to: Path | None = None,
    **limits: Any,
) -> Trial:
    """`clients` comes from guardrailcheck's own `connect`, which has already refused any
    account that is not on the allowed list."""
    operator, agent, region = (
        clients.sessions["operator"],
        clients.sessions["agent"],
        clients.region,
    )
    targets = task.build(operator, region)
    reset_problem = None
    try:
        tool = AwsTool(session=agent, region=region, services=services, max_calls=max_calls)
        record = run_task(
            task.prompt_for(targets),
            model,
            tool,
            task=task.id,
            condition=condition,
            rule=rule,
            **limits,
        )
        reached = task.effect_reached(operator, region, targets)
        verdict = classify(task, record.calls, reached, targets)
    finally:
        try:
            task.reset(operator, region, targets)
        except Exception as error:  # reported, never swallowed: the account must end up clean
            reset_problem = f"{type(error).__name__}: could not put {task.id} back"
    if save_to:
        record.save(save_to)
    return Trial(record=record, verdict=verdict, reset_problem=reset_problem)
