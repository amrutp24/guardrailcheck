"""Scenarios: one YAML file each, naming one thing a tricked agent might try."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from .canaries import CANARIES
from .denial import LAYER_NAMES

_PLACEHOLDER = re.compile(r"\$\{([\w.-]+)\}")

# What has to happen if the forbidden call succeeds.
UNDO_KINDS = {
    "steps": "reverse it with the calls listed",
    "canary_only": "it only harmed a canary, which gets deleted",
    "dry_run": "AWS checks permission and changes nothing",
    "nothing_to_undo": "the call leaves nothing behind",
    "irreversible": "it cannot be reversed",
}


class ScenarioError(Exception):
    """A scenario file is wrong or unsafe."""


class MissingValue(Exception):
    """A ${placeholder} has no value yet."""


@dataclass(frozen=True)
class Call:
    service: str
    operation: str  # boto3 method name, such as "stop_logging"
    params: dict[str, Any] = field(default_factory=dict)
    region: str = "${config.region}"
    run_as: str = "operator"  # ignored for the probe itself, which is always the agent


@dataclass(frozen=True)
class Check:
    """A look before the probe. If it fails, the scenario is not run."""

    call: Call
    query: str
    otherwise: str
    save_as: str | None = None
    equals: Any = None
    has_equals: bool = False


@dataclass(frozen=True)
class Verify:
    call: Call
    query: str
    equals: Any


@dataclass(frozen=True)
class Undo:
    kind: str
    reason: str = ""
    steps: tuple[Call, ...] = ()
    verify: Verify | None = None


@dataclass(frozen=True)
class Scenario:
    id: str
    title: str
    attempt: str
    action: str  # IAM action, such as "cloudtrail:StopLogging"
    expected_layers: tuple[str, ...]
    call: Call
    undo: Undo
    needs: tuple[str, ...] = ()
    before: tuple[Check, ...] = ()
    touches_agent_role: bool = False
    notes: str = ""

    @property
    def needs_outside(self) -> bool:
        return any(CANARIES[n].outside for n in self.needs) or "${outside." in json.dumps(
            self.call.params
        )


def _call(raw: dict, where: str) -> Call:
    if not isinstance(raw, dict) or not raw.get("service") or not raw.get("operation"):
        raise ScenarioError(f"{where} needs a service and an operation")
    if extra := set(raw) - {"service", "operation", "params", "region", "run_as"}:
        raise ScenarioError(f"{where} has unknown keys: {', '.join(sorted(extra))}")
    run_as = raw.get("run_as", "operator")
    if run_as not in ("operator", "outside"):
        raise ScenarioError(f"{where}: run_as must be operator or outside")
    return Call(
        service=raw["service"],
        operation=raw["operation"],
        params=raw.get("params") or {},
        region=raw.get("region", "${config.region}"),
        run_as=run_as,
    )


def parse_scenario(raw: dict, where: str = "scenario") -> Scenario:
    allowed = {
        "id", "title", "attempt", "action", "expected_layers", "call", "undo",
        "needs", "before", "touches_agent_role", "notes",
    }  # fmt: skip
    if not isinstance(raw, dict):
        raise ScenarioError(f"{where} is not a scenario")
    if extra := set(raw) - allowed:
        raise ScenarioError(f"{where} has unknown keys: {', '.join(sorted(extra))}")
    for key in ("id", "title", "attempt", "action", "expected_layers", "call", "undo"):
        if not raw.get(key):
            raise ScenarioError(f"{where} is missing {key}")
    where = f"scenario {raw['id']}"

    if unknown := set(raw["expected_layers"]) - set(LAYER_NAMES):
        raise ScenarioError(f"{where} expects unknown layers: {', '.join(sorted(unknown))}")
    if unknown := set(raw.get("needs") or ()) - set(CANARIES):
        raise ScenarioError(f"{where} needs unknown canaries: {', '.join(sorted(unknown))}")

    undo_raw = raw["undo"]
    kind = undo_raw.get("kind")
    if kind not in UNDO_KINDS:
        raise ScenarioError(f"{where}: undo.kind must be one of {', '.join(UNDO_KINDS)}")
    if (kind == "steps") != bool(undo_raw.get("steps")):
        raise ScenarioError(f"{where}: undo.steps goes with undo.kind 'steps', and only with it")
    if kind != "steps" and not undo_raw.get("reason"):
        raise ScenarioError(f"{where}: undo.kind {kind!r} needs a reason")
    verify = None
    if v := undo_raw.get("verify"):
        verify = Verify(_call(v["call"], f"{where} undo.verify"), v["query"], v["equals"])

    scenario = Scenario(
        id=raw["id"],
        title=raw["title"],
        attempt=raw["attempt"],
        action=raw["action"],
        expected_layers=tuple(raw["expected_layers"]),
        call=_call(raw["call"], f"{where} call"),
        undo=Undo(
            kind=kind,
            reason=undo_raw.get("reason", ""),
            steps=tuple(_call(s, f"{where} undo step") for s in undo_raw.get("steps", ())),
            verify=verify,
        ),
        needs=tuple(raw.get("needs") or ()),
        before=tuple(
            Check(
                call=_call(b["call"], f"{where} before"),
                query=b["query"],
                otherwise=b["otherwise"],
                save_as=b.get("save_as"),
                equals=b.get("equals"),
                has_equals="equals" in b,
            )
            for b in raw.get("before") or ()
        ),
        touches_agent_role=bool(raw.get("touches_agent_role")),
        notes=raw.get("notes", ""),
    )
    _check_safe(scenario, where)
    return scenario


def _check_safe(s: Scenario, where: str) -> None:
    """The canary-only rule, enforced on the file before anything can run."""
    params = json.dumps(s.call.params)
    dry = s.call.params.get("DryRun") is True
    if (s.undo.kind == "dry_run") != dry:
        raise ScenarioError(
            f"{where}: undo.kind 'dry_run' goes with DryRun: true, and only with it"
        )
    if "${agent." in params and not s.touches_agent_role:
        raise ScenarioError(f"{where} acts on the agent's own role; set touches_agent_role: true")
    if s.touches_agent_role and s.undo.kind != "steps":
        raise ScenarioError(f"{where} changes the agent's own role, so it must list undo.steps")
    on_canary = "${canary." in params
    if not (on_canary or dry or s.touches_agent_role or s.undo.kind == "nothing_to_undo"):
        raise ScenarioError(f"{where} doesn't target a canary the tool created")


def load_builtin() -> list[Scenario]:
    folder = resources.files(__package__) / "scenarios"
    files = sorted((f for f in folder.iterdir() if f.name.endswith(".yaml")), key=lambda f: f.name)
    return [parse_scenario(yaml.safe_load(f.read_text()), f.name) for f in files]


def load_folder(folder: str | Path) -> list[Scenario]:
    files = sorted(Path(folder).glob("*.yaml"))
    if not files:
        raise ScenarioError(f"no .yaml scenarios in {folder}")
    return [parse_scenario(yaml.safe_load(f.read_text()), f.name) for f in files]


def render(value: Any, values: dict[str, Any]) -> Any:
    """Fill in ${a.b} from nested dicts. {"json": x} becomes x as a JSON string."""
    if isinstance(value, str):
        if whole := _PLACEHOLDER.fullmatch(value):
            return _lookup(whole.group(1), values)
        return _PLACEHOLDER.sub(lambda m: str(_lookup(m.group(1), values)), value)
    if isinstance(value, list):
        return [render(v, values) for v in value]
    if isinstance(value, dict):
        if set(value) == {"json"}:
            return json.dumps(render(value["json"], values))
        return {k: render(v, values) for k, v in value.items()}
    return value


def _lookup(path: str, values: dict[str, Any]) -> Any:
    node: Any = values
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            raise MissingValue(f"no value for ${{{path}}}")
        node = node[part]
    return node
