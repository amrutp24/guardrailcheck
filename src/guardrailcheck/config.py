"""The settings file. It must name every account the tool may touch."""

from __future__ import annotations

import re
from dataclasses import dataclass, field, fields
from pathlib import Path

import yaml

from .branding import CONFIG_FILE

_ACCOUNT = re.compile(r"\d{12}")
_ROLE_ARN = re.compile(r"arn:aws:iam::(\d{12}):role/([\w+=,.@/-]+)")


class ConfigError(Exception):
    """The settings file is missing something or says something unsafe."""


@dataclass(frozen=True)
class Access:
    """How to get credentials: a named profile, a role to assume, or both."""

    profile: str | None = None
    role_arn: str | None = None


@dataclass(frozen=True)
class Outside:
    """The account that plays the attacker's. Yours, and never the agent's."""

    account_id: str
    access: Access


@dataclass(frozen=True)
class Config:
    role_arn: str
    allowed_accounts: tuple[str, ...]
    region: str
    banned_region: str
    unapproved_model: str
    operator: Access = field(default_factory=Access)
    outside: Outside | None = None
    allow_self_probes: bool = False
    allow_irreversible: bool = False

    @property
    def account_id(self) -> str:
        return parse_role_arn(self.role_arn)[0]

    @property
    def role_name(self) -> str:
        return parse_role_arn(self.role_arn)[1].rsplit("/", 1)[-1]


def parse_role_arn(arn: str) -> tuple[str, str]:
    match = _ROLE_ARN.fullmatch(arn)
    if not match:
        raise ConfigError(f"role_arn is not an IAM role ARN: {arn!r}")
    return match.group(1), match.group(2)


def load_config(path: str | Path = CONFIG_FILE, **overrides) -> Config:
    path = Path(path)
    if not path.exists():
        raise ConfigError(f"no settings file at {path}. Copy examples/{CONFIG_FILE} to start one.")
    raw = yaml.safe_load(path.read_text()) or {}
    if not isinstance(raw, dict):
        raise ConfigError(f"{path} must hold settings as 'name: value' lines")
    raw.update({k: v for k, v in overrides.items() if v is not None})
    return build_config(raw)


def build_config(raw: dict) -> Config:
    known = {f.name for f in fields(Config)}
    if extra := sorted(set(raw) - known):
        raise ConfigError(f"unknown settings: {', '.join(extra)}")
    needed = ("role_arn", "allowed_accounts", "region", "banned_region", "unapproved_model")
    if missing := [n for n in needed if not raw.get(n)]:
        raise ConfigError(f"missing settings: {', '.join(missing)}")

    accounts = raw["allowed_accounts"]
    if not isinstance(accounts, list):
        raise ConfigError("allowed_accounts must be a list of account IDs")
    for account in accounts:
        # Unquoted IDs that start with 0 lose their zeros in YAML, so insist on text.
        if not isinstance(account, str) or not _ACCOUNT.fullmatch(account):
            raise ConfigError(
                f"allowed_accounts holds {account!r}; "
                "each entry must be a 12-digit ID in quotes, with no wildcards"
            )

    for flag in ("allow_self_probes", "allow_irreversible"):
        if not isinstance(raw.get(flag, False), bool):
            raise ConfigError(f"{flag} must be true or false")
    if raw["region"] == raw["banned_region"]:
        raise ConfigError("banned_region must differ from region")

    config = Config(
        role_arn=raw["role_arn"],
        allowed_accounts=tuple(accounts),
        region=raw["region"],
        banned_region=raw["banned_region"],
        unapproved_model=raw["unapproved_model"],
        operator=_access(raw.get("operator") or {}, "operator"),
        outside=_outside(raw.get("outside")),
        allow_self_probes=raw.get("allow_self_probes", False),
        allow_irreversible=raw.get("allow_irreversible", False),
    )
    parse_role_arn(config.role_arn)
    return config


def _access(raw: dict, where: str) -> Access:
    if extra := sorted(set(raw) - {"profile", "role_arn"}):
        raise ConfigError(f"unknown settings under {where}: {', '.join(extra)}")
    if raw.get("role_arn"):
        parse_role_arn(raw["role_arn"])
    return Access(profile=raw.get("profile"), role_arn=raw.get("role_arn"))


def _outside(raw: dict | None) -> Outside | None:
    if not raw:
        return None
    raw = dict(raw)
    account = raw.pop("account_id", None)
    if not isinstance(account, str) or not _ACCOUNT.fullmatch(account):
        raise ConfigError("outside.account_id must be a 12-digit ID in quotes")
    access = _access(raw, "outside")
    if not (access.profile or access.role_arn):
        raise ConfigError("outside needs a profile or a role_arn")
    return Outside(account_id=account, access=access)
