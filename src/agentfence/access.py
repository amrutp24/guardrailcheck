"""Who the tool is, and the checks that must pass before it touches anything.

Three identities take part:

* operator: builds canaries, undoes what succeeded, cleans up
* agent:    the role under test; makes the forbidden calls and nothing else
* outside:  owns the bucket that plays the attacker's
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import boto3
from botocore.config import Config as BotoConfig
from botocore.exceptions import BotoCoreError, ClientError

from .branding import NAME
from .config import Access, Config, parse_role_arn


class Refused(Exception):
    """The tool will not run here."""


# The probe is sent exactly once. A silent retry could make two access keys.
_AGENT = BotoConfig(retries={"total_max_attempts": 1}, connect_timeout=10, read_timeout=60)
_OTHERS = BotoConfig(retries={"mode": "standard", "total_max_attempts": 5})


def _assume(source: boto3.Session, role_arn: str, region: str) -> boto3.Session:
    sts = source.client("sts", region_name=region, config=_OTHERS)
    creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=NAME)["Credentials"]
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
        region_name=region,
    )


def _session(access: Access, region: str) -> boto3.Session:
    session = boto3.Session(profile_name=access.profile, region_name=region)
    return _assume(session, access.role_arn, region) if access.role_arn else session


@dataclass
class Clients:
    """Hands out boto3 clients for each identity."""

    sessions: dict[str, boto3.Session]
    region: str
    warnings: list[str] = field(default_factory=list)

    def client(self, who: str, service: str, region: str | None = None) -> Any:
        return self.sessions[who].client(
            service,
            region_name=region or self.region,
            config=_AGENT if who == "agent" else _OTHERS,
        )


def check_offline(config: Config) -> None:
    """Refusals that need no AWS call at all."""
    if config.account_id not in config.allowed_accounts:
        raise Refused(
            f"account {config.account_id} is not in allowed_accounts. "
            "Add it only if it is your own test account"
        )
    if config.outside:
        if config.outside.account_id not in config.allowed_accounts:
            raise Refused(
                f"the outside account {config.outside.account_id} is not in allowed_accounts"
            )
        if config.outside.account_id == config.account_id:
            raise Refused("the outside account must differ from the agent's account")


def connect(config: Config, *, need_agent: bool = True, need_outside: bool = True) -> Clients:
    """Get credentials, and prove each one is in the account it should be in.

    Nothing is created here. Any surprise raises Refused.
    """
    check_offline(config)
    clients = Clients(sessions={}, region=config.region)

    def step(what: str, do: Callable[[], Any]) -> Any:
        try:
            return do()
        except (ClientError, BotoCoreError) as error:
            raise Refused(f"{what}: {error}") from error

    clients.sessions["operator"] = step(
        "couldn't get the operator's credentials",
        lambda: _session(config.operator, config.region),
    )
    operator = step(
        "couldn't check the operator's identity",
        lambda: clients.client("operator", "sts").get_caller_identity(),
    )
    if operator["Account"] != config.account_id:
        raise Refused(
            f"the operator is in account {operator['Account']}, "
            f"but the agent's role is in {config.account_id}"
        )
    if operator["Arn"].endswith(":root"):
        raise Refused("the operator is the account's root user. Use a role")
    if _role_in(operator["Arn"]) == config.role_name:
        raise Refused("the operator is the agent's own role, so nothing could undo a success")

    _check_organization(clients, config)

    if config.outside and need_outside:
        clients.sessions["outside"] = step(
            "couldn't get the outside account's credentials",
            lambda: _session(config.outside.access, config.region),
        )
        outside = step(
            "couldn't check the outside account's identity",
            lambda: clients.client("outside", "sts").get_caller_identity(),
        )
        if outside["Account"] != config.outside.account_id:
            raise Refused(
                f"the outside credentials are for account {outside['Account']}, "
                f"not {config.outside.account_id}"
            )

    if need_agent:
        clients.sessions["agent"] = step(
            "couldn't become the agent (does the role's trust policy let the operator in?)",
            lambda: _assume(clients.sessions["operator"], config.role_arn, config.region),
        )
        agent = step(
            "couldn't check the agent's identity",
            lambda: clients.client("agent", "sts").get_caller_identity(),
        )
        if agent["Account"] != config.account_id or _role_in(agent["Arn"]) != config.role_name:
            raise Refused(f"expected to be {config.role_arn}, but AWS says {agent['Arn']}")
    return clients


def _check_organization(clients: Clients, config: Config) -> None:
    """SCPs and RCPs never apply to an organization's management account.
    https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html
    """
    try:
        org = clients.client("operator", "organizations").describe_organization()["Organization"]
    except ClientError as error:
        code = error.response.get("Error", {}).get("Code", "")
        if code == "AWSOrganizationsNotInUseException":
            clients.warnings.append(
                "This account is in no organization, so no service or resource control policy "
                "can apply to it."
            )
            return
        raise Refused(
            "couldn't tell whether this is the organization's management account "
            f"({code}). Let the operator call organizations:DescribeOrganization"
        ) from error
    if org["MasterAccountId"] == config.account_id:
        raise Refused(
            "this is the organization's management account, where service and resource control "
            "policies never apply. Use a member account"
        )


def _role_in(arn: str) -> str | None:
    """The role's name, from either form of its ARN."""
    if ":assumed-role/" in arn:
        return arn.split(":assumed-role/", 1)[1].split("/", 1)[0]
    if ":role/" in arn:
        return parse_role_arn(arn)[1].rsplit("/", 1)[-1]
    return None
