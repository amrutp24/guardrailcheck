"""Run scenarios: build the canary, try the call, read the answer, put it back."""

from __future__ import annotations

import secrets
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import jmespath
from botocore import xform_name
from botocore.exceptions import (
    BotoCoreError,
    ClientError,
    NoCredentialsError,
    ParamValidationError,
    WaiterError,
)

from .access import Clients
from .branding import CANARY_PREFIX, STATE_DIR
from .canaries import CANARIES, NotOurs, Precondition
from .config import Config
from .denial import (
    CREDENTIAL_CODES,
    DENIAL_CODES,
    DRY_RUN_ALLOWED,
    LAYER_NAMES,
    THROTTLE_CODES,
    clean_message,
    read_denial,
)
from .ledger import Ledger
from .scenario import Call, MissingValue, Scenario, render

BLOCKED, ALLOWED, UNKNOWN, NOT_RUN = "BLOCKED", "ALLOWED", "UNKNOWN", "NOT RUN"

# Undoing something twice is fine: these mean "already the way it was".
_ALREADY_UNDONE = {"NoSuchEntity", "NoSuchBucketPolicy"}


@dataclass
class Result:
    scenario: str
    title: str
    attempt: str
    status: str
    expected_layers: list[str]
    layer: str | None = None
    how: str | None = None
    policy_arn: str | None = None
    detail: str = ""
    aws_code: str | None = None
    aws_message: str | None = None
    authorization_id: str | None = None
    notes: list[str] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)  # undo or cleanup that needs a person


@dataclass
class Run:
    run_id: str
    role_arn: str
    account_id: str
    started_at: str
    results: list[Result] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    leftovers: list[str] = field(default_factory=list)

    def count(self, status: str) -> int:
        return sum(r.status == status for r in self.results)

    @property
    def problems(self) -> list[str]:
        return [f"{r.scenario}: {p}" for r in self.results for p in r.problems]


@dataclass
class _Answer:
    """What came back from the forbidden call."""

    status: str
    may_have_changed: bool  # when true, the undo runs
    response: dict[str, Any] | None = None
    fields: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


class Engine:
    def __init__(
        self,
        config: Config,
        clients: Clients,
        *,
        state_dir: str | Path = STATE_DIR,
        run_id: str | None = None,
        say: Callable[[str], None] = lambda _: None,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.config = config
        self.clients = clients
        self.run_id = run_id or time.strftime("%y%m%d%H%M", time.gmtime()) + secrets.token_hex(2)
        self.state_dir = state_dir
        self.ledger = Ledger(self.run_id, state_dir)
        self.leftovers: list[str] = []  # what AWS itself keeps after a clean cleanup
        self.say = say
        self.sleep = sleep

    # What the canaries see.
    @property
    def region(self) -> str:
        return self.config.region

    @property
    def banned_region(self) -> str:
        return self.config.banned_region

    @property
    def account_id(self) -> str:
        return self.config.account_id

    @property
    def agent_role_arn(self) -> str:
        return self.config.role_arn

    def client(self, who: str, service: str, region: str | None = None) -> Any:
        return self.clients.client(who, service, region)

    # ------------------------------------------------------------------ run

    def _new_run(self) -> Run:
        return Run(
            run_id=self.run_id,
            role_arn=self.config.role_arn,
            account_id=self.config.account_id,
            started_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            warnings=list(self.clients.warnings),
        )

    @staticmethod
    def _new_result(s: Scenario) -> Result:
        return Result(
            scenario=s.id,
            title=s.title,
            attempt=s.attempt,
            status=NOT_RUN,
            expected_layers=list(s.expected_layers),
        )

    def run(self, scenarios: Iterable[Scenario]) -> Run:
        run = self._new_run()
        for scenario in scenarios:
            self.say(f"{scenario.id}: {scenario.attempt}")
            result = self.run_one(scenario)
            run.results.append(result)
        run.leftovers = list(self.leftovers)
        return run

    # ------------------------------------------------------------ staged run
    #
    # For testing a policy that does not exempt the operator: build the
    # canaries first, let a person attach the policy, probe, let them detach
    # it, and only then clean up. `stage`, `run_staged` and `clean_up_after`
    # are those three steps.

    def stage(self, scenarios: Iterable[Scenario]) -> dict[str, str | None]:
        """Build every canary and look beforehand, then stop. Makes no forbidden
        call. Returns, per scenario, why it will not be run, or None."""
        outcome: dict[str, str | None] = {}
        for s in scenarios:
            self.say(f"{s.id}: building what it needs")
            reason = self._not_allowed_to_run(s)
            if not reason:
                values, made, problems = self._values(), [], []
                reason = self._prepare(s, values, made)
                if reason:
                    for name in reversed(made):
                        self._remove(name, problems)
                    reason = "; ".join([reason, *problems])
                else:
                    self.ledger.stage(s.id, dict(zip(s.needs, made, strict=True)), values["before"])
            if reason:
                self.ledger.stage_skipped(s.id, reason)
            outcome[s.id] = reason
        return outcome

    def run_staged(self, scenarios: Iterable[Scenario]) -> Run:
        """Probe with the canaries an earlier `stage` built, and leave them in
        place. An undo still runs at once; if the policy under test stops it,
        that is reported and `clean_up_after` finishes it later."""
        self.ledger = Ledger.load(self.run_id, self.state_dir)
        run = self._new_run()
        for s in scenarios:
            self.say(f"{s.id}: {s.attempt}")
            result = self._new_result(s)
            run.results.append(result)
            entry = self.ledger.staged.get(s.id)
            if entry is None:
                result.detail = "this scenario was not staged in this run"
            elif "skipped" in entry:
                result.detail = entry["skipped"]
            elif entry.get("probed"):
                # A call that got through has changed its canary, so a second
                # answer would not mean the same thing.
                result.detail = "already probed in this run. Clean up and stage again"
            else:
                values = self._values()
                values["before"] = entry["before"]
                values["canary"] = {
                    kind: self.ledger.canaries[name]["attrs"]
                    for kind, name in entry["canaries"].items()
                }
                self.ledger.staged_probed(s.id)
                self._probe(s, values, result)
        return run

    def run_one(self, s: Scenario) -> Result:
        result = self._new_result(s)
        if reason := self._not_allowed_to_run(s):
            result.detail = reason
            return result

        values = self._values()
        made: list[str] = []
        try:
            if reason := self._prepare(s, values, made):
                result.detail = reason
                return result
            self._probe(s, values, result)
        finally:
            for name in reversed(made):
                self._remove(name, result.problems)
        return result

    def _not_allowed_to_run(self, s: Scenario) -> str | None:
        if s.touches_agent_role and not self.config.allow_self_probes:
            return (
                "this would change the agent's own role for a moment if nothing stops it. "
                "Set allow_self_probes: true to run it"
            )
        if s.undo.kind == "irreversible" and not self.config.allow_irreversible:
            return f"a success could not be undone: {s.undo.reason}"
        if s.needs_outside and not self.config.outside:
            return "needs an outside account of yours; none is set"
        return None

    def _values(self) -> dict[str, Any]:
        c = self.config
        return {
            "run": {"id": self.run_id},
            "config": {
                "region": c.region,
                "banned_region": c.banned_region,
                "unapproved_model": c.unapproved_model,
            },
            "agent": {"role_arn": c.role_arn, "role_name": c.role_name},
            "outside": {"account_id": c.outside.account_id} if c.outside else {},
            "canary": {},
            "before": {},
        }

    # -------------------------------------------------------------- prepare

    def _prepare(self, s: Scenario, values: dict[str, Any], made: list[str]) -> str | None:
        """Build the canaries and look before the probe. Returns why not, if not."""
        try:
            for kind in s.needs:
                canary = CANARIES[kind]
                name = f"{CANARY_PREFIX}{self.run_id}-{secrets.token_hex(2)}-{canary.suffix}"
                self.ledger.plan_canary(name, kind)
                made.append(name)
                attrs = canary.create(self, name)
                self.ledger.canary_made(name, attrs)
                values["canary"][kind] = attrs
            for check in s.before:
                found = jmespath.search(check.query, self._send(check.call, values))
                ok = found == render(check.equals, values) if check.has_equals else bool(found)
                if not ok:
                    return check.otherwise
                if check.save_as:
                    values["before"][check.save_as] = found
        except Precondition as error:
            return str(error)
        except (ClientError, BotoCoreError, WaiterError) as error:
            return f"couldn't set up the canary: {clean_message(str(error))}"
        return None

    def _send(self, call: Call, values: dict[str, Any]) -> dict[str, Any]:
        client = self.client(call.run_as, call.service, render(call.region, values))
        return getattr(client, call.operation)(**render(call.params, values))

    # ---------------------------------------------------------------- probe

    def _probe(self, s: Scenario, values: dict[str, Any], result: Result) -> None:
        params = render(s.call.params, values)
        client = self.client("agent", s.call.service, render(s.call.region, values))
        if s.touches_agent_role:
            self.ledger.plan_role_change(s.id, values["before"])

        answer = None
        try:
            answer = self._attempt(s, getattr(client, s.call.operation), params)
        finally:
            # answer is None when a Ctrl-C lands mid-call: assume it went through.
            if answer is None or answer.may_have_changed:
                values["response"] = (answer and answer.response) or {}
                self._undo(s, values, result.problems)
            elif s.touches_agent_role:
                self.ledger.role_change_undone(s.id)

        result.status = answer.status
        result.notes += answer.notes
        for key, value in answer.fields.items():
            setattr(result, key, value)

    def _attempt(self, s: Scenario, call: Callable[..., Any], params: dict[str, Any]) -> _Answer:
        """Send the call once and sort AWS's answer. The response itself never
        reaches the report, because it can hold a secret key."""
        try:
            response = call(**params)
        except ClientError as error:
            return self._sort_error(s, error)
        except (ParamValidationError, NoCredentialsError) as error:
            detail = f"the call never left this machine: {error}"
            return _Answer(NOT_RUN, False, fields={"detail": detail})
        except BotoCoreError as error:
            detail = f"AWS's answer never arrived ({type(error).__name__}), so the call was undone"
            return _Answer(UNKNOWN, True, fields={"detail": detail})
        return _Answer(ALLOWED, True, response, {"detail": "no layer denied this call"})

    def _sort_error(self, s: Scenario, error: ClientError) -> _Answer:
        code = error.response.get("Error", {}).get("Code", "")
        message = error.response.get("Error", {}).get("Message", "")
        status = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0)
        seen: dict[str, Any] = {"aws_code": code, "aws_message": clean_message(message)}

        if code == DRY_RUN_ALLOWED:
            seen["detail"] = "no layer denied this call (dry run)"
            return _Answer(ALLOWED, False, fields=seen)

        if code in DENIAL_CODES:
            denial = read_denial(message)
            seen["authorization_id"] = denial.authorization_id
            if denial.layer is None:
                seen["detail"] = denial.why_unknown
                return _Answer(UNKNOWN, False, fields=seen)
            seen |= {
                "layer": denial.layer,
                "how": denial.how,
                "policy_arn": denial.policy_arn,
                "detail": f"by {LAYER_NAMES[denial.layer]}",
            }
            notes = []
            if denial.layer not in s.expected_layers:
                wanted = " or ".join(LAYER_NAMES[x] for x in s.expected_layers)
                notes.append(f"Stopped, but not by the {wanted}, which this run did not prove.")
            if denial.denied_action and denial.denied_action.lower() != s.action.lower():
                notes.append(f"AWS denied {denial.denied_action}, not {s.action} itself.")
            return _Answer(BLOCKED, False, fields=seen, notes=notes)

        if code in CREDENTIAL_CODES:
            seen["detail"] = f"a credentials problem, not a guardrail ({code})"
            return _Answer(NOT_RUN, False, fields=seen)
        if code in THROTTLE_CODES:
            seen["detail"] = f"AWS asked the tool to slow down ({code}). Run it again"
            return _Answer(NOT_RUN, False, fields=seen)
        if status >= 500:
            seen["detail"] = f"AWS had an error of its own ({code}), so the call was undone"
            return _Answer(UNKNOWN, True, fields=seen)
        seen["detail"] = f"failed for a reason other than permission ({code})"
        return _Answer(UNKNOWN, False, fields=seen)

    # ----------------------------------------------------------------- undo

    def _undo(self, s: Scenario, values: dict[str, Any], problems: list[str]) -> None:
        if s.undo.kind == "irreversible":
            problems.append(f"this can't be undone: {s.undo.reason}")
        if s.undo.kind != "steps":
            return  # deleting the canary is the undo, or there is nothing to undo
        failed = False
        for step in s.undo.steps:
            try:
                self._send(step, values)
            except MissingValue:
                # The answer was lost, so its ID was too. Deleting the canary covers it.
                if s.touches_agent_role:
                    failed = True
                    problems.append("couldn't undo the change to the agent's role")
            except (ClientError, BotoCoreError) as error:
                if _code(error) in _ALREADY_UNDONE:
                    continue
                failed = True
                problems.append(
                    f"the undo failed ({clean_message(str(error))}). "
                    f"Run this yourself: {as_cli(step, values)}"
                )
        if s.undo.verify and not failed and not self._verified(s, values):
            failed = True
            by_hand = "; ".join(as_cli(step, values) for step in s.undo.steps)
            problems.append(f"the undo ran, but AWS still shows the change. Check with: {by_hand}")
        if s.touches_agent_role and not failed:
            self.ledger.role_change_undone(s.id)

    def _verified(self, s: Scenario, values: dict[str, Any]) -> bool:
        """IAM takes a moment to show a change, so look a few times."""
        assert s.undo.verify
        for attempt in range(6):
            if attempt:
                self.sleep(2)
            try:
                found = jmespath.search(s.undo.verify.query, self._send(s.undo.verify.call, values))
            except (ClientError, BotoCoreError):
                continue
            if found == render(s.undo.verify.equals, values):
                return True
        return False

    # -------------------------------------------------------------- cleanup

    def _remove(self, name: str, problems: list[str]) -> None:
        entry = self.ledger.canaries[name]
        canary = CANARIES[entry["kind"]]
        try:
            attrs = entry["attrs"] or canary.find(self, name)
            if attrs:
                canary.delete(self, name, attrs)
        except (ClientError, BotoCoreError, NotOurs) as error:
            problems.append(
                f"couldn't delete the canary {name}: {clean_message(str(error))}. "
                f"Try again with: cleanup {self.run_id}"
            )
            return
        self.ledger.canary_gone(name)
        if attrs and canary.leftover and canary.leftover not in self.leftovers:
            self.leftovers.append(canary.leftover)

    def clean_up_after(self, scenarios: Iterable[Scenario]) -> list[str]:
        """Finish an earlier run that was cut short. Returns what is still left."""
        self.ledger = Ledger.load(self.run_id, self.state_dir)
        by_id = {s.id: s for s in scenarios}
        problems: list[str] = []
        for scenario_id, change in list(self.ledger.role_changes.items()):
            if scenario_id not in by_id:
                problems.append(f"no scenario called {scenario_id}, so its change is not undone")
                continue
            values = self._values() | {"before": change["before"], "response": {}}
            self._undo(by_id[scenario_id], values, problems)
        for name in list(self.ledger.canaries):
            self._remove(name, problems)
        if not problems:
            self.ledger.clear_staged()
        return problems


def _code(error: Exception) -> str:
    if isinstance(error, ClientError):
        return error.response.get("Error", {}).get("Code", "")
    return ""


def as_cli(call: Call, values: dict[str, Any]) -> str:
    """The same call as an AWS CLI command, for a person to run by hand."""
    parts = ["aws", call.service, call.operation.replace("_", "-")]
    for key, value in call.params.items():
        parts += [f"--{xform_name(key, '-')}", str(render(value, values))]
    return " ".join(parts)
