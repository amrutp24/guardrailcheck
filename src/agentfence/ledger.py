"""The run's written record, so cleanup works even after a crash.

A canary is written down before it is created, and a change to the agent's role
is written down before it is tried. Whatever is still in the file when a run
ends is what `cleanup` has to deal with.

A staged run also keeps, per scenario, which canaries were built for it and
what was seen beforehand, so the probe can come later.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from .branding import STATE_DIR


class Ledger:
    def __init__(self, run_id: str, folder: str | Path = STATE_DIR):
        if not re.fullmatch(r"[a-z0-9]+", run_id):
            raise ValueError(f"not a run id: {run_id!r}")
        self.run_id = run_id
        self.path = Path(folder) / f"{run_id}.json"
        self.canaries: dict[str, dict[str, Any]] = {}
        self.role_changes: dict[str, dict[str, Any]] = {}
        self.staged: dict[str, dict[str, Any]] = {}

    @classmethod
    def load(cls, run_id: str, folder: str | Path = STATE_DIR) -> Ledger:
        ledger = cls(run_id, folder)
        data = json.loads(ledger.path.read_text())
        ledger.canaries = data["canaries"]
        ledger.role_changes = data["role_changes"]
        ledger.staged = data.get("staged", {})
        return ledger

    @property
    def is_clear(self) -> bool:
        return not (self.canaries or self.role_changes or self.staged)

    def plan_canary(self, name: str, kind: str) -> None:
        self.canaries[name] = {"kind": kind, "attrs": None}
        self._save()

    def canary_made(self, name: str, attrs: dict[str, Any]) -> None:
        self.canaries[name]["attrs"] = attrs
        self._save()

    def canary_gone(self, name: str) -> None:
        self.canaries.pop(name, None)
        self._save()

    def plan_role_change(self, scenario_id: str, before: dict[str, Any]) -> None:
        self.role_changes[scenario_id] = {"before": before}
        self._save()

    def role_change_undone(self, scenario_id: str) -> None:
        self.role_changes.pop(scenario_id, None)
        self._save()

    def stage(self, scenario_id: str, canaries: dict[str, str], before: dict[str, Any]) -> None:
        self.staged[scenario_id] = {"canaries": canaries, "before": before}
        self._save()

    def stage_skipped(self, scenario_id: str, reason: str) -> None:
        self.staged[scenario_id] = {"skipped": reason}
        self._save()

    def staged_probed(self, scenario_id: str) -> None:
        self.staged[scenario_id]["probed"] = True
        self._save()

    def clear_staged(self) -> None:
        self.staged = {}
        self._save()

    def _save(self) -> None:
        if self.is_clear:
            self.path.unlink(missing_ok=True)
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "canaries": self.canaries,
            "role_changes": self.role_changes,
            "staged": self.staged,
        }
        # Write beside, then swap, so a crash never leaves half a file.
        draft = self.path.with_suffix(".tmp")
        draft.write_text(json.dumps(data, indent=2))
        os.replace(draft, self.path)
