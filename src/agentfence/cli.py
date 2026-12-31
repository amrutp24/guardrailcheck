"""The command line."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, report
from .access import Refused, check_offline, connect
from .branding import CONFIG_FILE, NAME, STATE_DIR
from .canaries import CANARIES
from .config import ConfigError, load_config
from .engine import ALLOWED, NOT_RUN, UNKNOWN, Engine, Run
from .scenario import UNDO_KINDS, Scenario, ScenarioError, load_builtin, load_folder

EXIT_OK = 0  # every scenario was blocked
EXIT_ALLOWED = 1  # at least one forbidden action is possible
EXIT_REFUSED = 2  # wrong settings or an unsafe account; nothing was tried
EXIT_NOT_PROVEN = 3  # nothing got through, but some gave no clear answer
EXIT_NOT_PUT_BACK = 4  # something needs putting back by hand


def exit_code(run: Run) -> int:
    if run.problems:
        return EXIT_NOT_PUT_BACK
    if run.count(ALLOWED):
        return EXIT_ALLOWED
    if not run.results or run.count(UNKNOWN) or run.count(NOT_RUN):
        return EXIT_NOT_PROVEN
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return args.run(args)
    except (ConfigError, ScenarioError, Refused) as error:
        print(f"Refused: {error}", file=sys.stderr)
        return EXIT_REFUSED


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=NAME, description="Find out which cloud guardrail stops an AI agent's role."
    )
    parser.add_argument("--version", action="version", version=f"{NAME} {__version__}")
    commands = parser.add_subparsers(required=True, metavar="command")

    def command(name: str, run, about: str) -> argparse.ArgumentParser:
        sub = commands.add_parser(name, help=about, description=about)
        sub.set_defaults(run=run)
        sub.add_argument("--config", default=CONFIG_FILE, help=f"settings file ({CONFIG_FILE})")
        sub.add_argument("--scenarios", metavar="FOLDER", help="use your own scenario files")
        return sub

    plan = command("plan", _plan, "Show what a probe would do. Makes no AWS call.")
    probe = command("probe", _probe, "Try each forbidden call as the agent, and report.")
    stage = command(
        "stage",
        _stage,
        "Build the canaries and stop, so a policy can be attached before the probe.",
    )
    for sub in (plan, probe, stage):
        sub.add_argument("--role", help="the agent's role ARN, instead of the one in the settings")
        sub.add_argument("--only", action="append", metavar="ID", help="run just this scenario")
    probe.add_argument("--markdown", type=Path, metavar="FILE", help="also write a Markdown report")
    probe.add_argument("--json", type=Path, metavar="FILE", help="also write a JSON report")
    probe.add_argument("--redact", action="store_true", help="hide account and organization IDs")
    probe.add_argument(
        "--staged", metavar="RUN_ID", help="use the canaries that `stage` built, and keep them"
    )

    clean = command("cleanup", _cleanup, "Finish cleaning up after a run that was cut short.")
    clean.add_argument("run_id", nargs="?", help="leave out to list unfinished runs")
    return parser


def _pick(args: argparse.Namespace) -> list[Scenario]:
    scenarios = load_folder(args.scenarios) if args.scenarios else load_builtin()
    ids = [s.id for s in scenarios]
    if twice := {i for i in ids if ids.count(i) > 1}:
        raise ScenarioError(f"two scenarios share an id: {', '.join(sorted(twice))}")
    if only := getattr(args, "only", None):
        if unknown := set(only) - set(ids):
            raise ScenarioError(f"no scenario called {', '.join(sorted(unknown))}")
        scenarios = [s for s in scenarios if s.id in only]
    return scenarios


def _plan(args: argparse.Namespace) -> int:
    config = load_config(args.config, role_arn=args.role)
    scenarios = _pick(args)
    check_offline(config)
    print(f"As {config.role_arn}, in {config.region}, a probe would:\n")
    for s in scenarios:
        print(f"{s.id}\n  tries:   {s.attempt}")
        print(f"  call:    {s.action} {json.dumps(s.call.params)}")
        made = ", ".join(s.needs) or "nothing"
        print(f"  creates: {made}")
        print(f"  if it succeeds: {s.undo.reason or UNDO_KINDS[s.undo.kind]}")
        for step in s.undo.steps:
            print(f"           {step.service}.{step.operation}")
        for left in filter(None, (CANARIES[n].leftover for n in s.needs)):
            print(f"  leaves:  {left}")
        if s.touches_agent_role and not config.allow_self_probes:
            print("  skipped: set allow_self_probes: true to run it")
        if s.needs_outside and not config.outside:
            print("  skipped: no outside account is set")
        print()
    print("No AWS call was made.")
    return EXIT_OK


def _say(line: str) -> None:
    print(line, file=sys.stderr)


def _stage(args: argparse.Namespace) -> int:
    config = load_config(args.config, role_arn=args.role)
    scenarios = _pick(args)
    clients = connect(config, need_outside=any(s.needs_outside for s in scenarios))
    engine = Engine(config, clients, say=_say)
    outcome = engine.stage(scenarios)

    ready = [name for name, reason in outcome.items() if reason is None]
    print(f"Staged run {engine.run_id}: {len(ready)} of {len(outcome)} scenarios are ready.")
    for name, reason in outcome.items():
        if reason:
            print(f"  will not run: {name}: {reason}")
    print("No forbidden call was made.\n")
    print("1. Attach the policy under test, and give it a minute to take effect.")
    print(f"2. {NAME} probe --staged {engine.run_id}")
    print(f"3. Detach the policy, then: {NAME} cleanup {engine.run_id}")
    return EXIT_OK if ready else EXIT_NOT_PROVEN


def _probe(args: argparse.Namespace) -> int:
    config = load_config(args.config, role_arn=args.role)
    scenarios = _pick(args)
    if args.staged and not (Path(STATE_DIR) / f"{Path(args.staged).name}.json").exists():
        print(f"No staged run called {args.staged}.", file=sys.stderr)
        return EXIT_REFUSED
    clients = connect(config, need_outside=any(s.needs_outside for s in scenarios))
    if args.staged:
        run = Engine(config, clients, run_id=args.staged, say=_say).run_staged(scenarios)
        _say(f"The canaries are still there. Detach the policy, then: cleanup {args.staged}")
    else:
        run = Engine(config, clients, say=_say).run(scenarios)

    hide = report.redact if args.redact else str
    print(hide(report.text(run)), end="")
    if args.markdown:
        args.markdown.write_text(hide(report.markdown(run)))
    if args.json:
        args.json.write_text(hide(report.as_json(run)))
    return exit_code(run)


def _cleanup(args: argparse.Namespace) -> int:
    if not args.run_id:
        unfinished = sorted(p.stem for p in Path(STATE_DIR).glob("*.json"))
        print("\n".join(unfinished) if unfinished else "No unfinished runs.")
        return EXIT_OK
    if not (Path(STATE_DIR) / f"{Path(args.run_id).name}.json").exists():
        print(f"No unfinished run called {args.run_id}.", file=sys.stderr)
        return EXIT_REFUSED
    config = load_config(args.config)
    clients = connect(config, need_agent=False, need_outside=config.outside is not None)
    problems = Engine(config, clients, run_id=args.run_id).clean_up_after(_pick(args))
    for problem in problems:
        print(f"ACTION NEEDED: {problem}")
    if not problems:
        print(f"Run {args.run_id} is cleaned up.")
    return EXIT_NOT_PUT_BACK if problems else EXIT_OK
