"""Everything that must stop the tool before it touches an account."""

from dataclasses import replace

import pytest

from guardrailcheck import access
from guardrailcheck.access import Refused, connect
from guardrailcheck.config import ConfigError, Outside, build_config
from guardrailcheck.scenario import ScenarioError, load_builtin, parse_scenario

GOOD = {
    "role_arn": "arn:aws:iam::111122223333:role/agent",
    "allowed_accounts": ["111122223333"],
    "region": "us-east-1",
    "banned_region": "eu-west-1",
    "unapproved_model": "m",
}


@pytest.mark.parametrize(
    ("change", "why"),
    [
        ({"allowed_accounts": []}, "missing settings"),
        ({"allowed_accounts": ["*"]}, "no wildcards"),
        ({"allowed_accounts": [111122223333]}, "in quotes"),
        ({"allowed_accounts": "111122223333"}, "must be a list"),
        ({"role_arn": "arn:aws:iam::111122223333:user/me"}, "not an IAM role"),
        ({"allow_self_probes": "yes"}, "true or false"),
        ({"banned_region": "us-east-1"}, "must differ"),
        ({"alowed_accounts": []}, "unknown settings"),
        ({"outside": {"account_id": "444455556666"}}, "needs a profile"),
    ],
)
def test_bad_settings_are_refused(change, why):
    with pytest.raises(ConfigError, match=why):
        build_config(GOOD | change)


def test_self_probes_are_off_unless_asked_for():
    assert build_config(GOOD).allow_self_probes is False


def test_unlisted_account_is_refused_before_any_aws_call(monkeypatch):
    monkeypatch.setattr(access.boto3, "Session", lambda **_: pytest.fail("called AWS"))
    config = build_config(GOOD | {"allowed_accounts": ["999999999999"]})
    with pytest.raises(Refused, match="not in allowed_accounts"):
        connect(config)


def test_unlisted_or_same_outside_account_is_refused(monkeypatch):
    monkeypatch.setattr(access.boto3, "Session", lambda **_: pytest.fail("called AWS"))
    outside = {"account_id": "444455556666", "profile": "p"}
    with pytest.raises(Refused, match="444455556666 is not in"):
        connect(build_config(GOOD | {"outside": outside}))
    with pytest.raises(Refused, match="must differ"):
        connect(build_config(GOOD | {"outside": outside | {"account_id": "111122223333"}}))


def test_operator_in_another_account_is_refused(aws):
    stray = replace(aws.config, operator=aws.config.outside.access)
    with pytest.raises(Refused, match="the operator is in account"):
        connect(stray)


def test_operator_that_is_the_agent_is_refused(aws):
    same = replace(aws.config, operator=replace(aws.config.operator, role_arn=aws.role_arn))
    with pytest.raises(Refused, match="agent's own role"):
        connect(same)


def test_management_account_is_refused(aws):
    """SCPs and RCPs never apply there, so results would mislead."""
    role = f"arn:aws:iam::{aws.management}:role/"
    config = replace(
        aws.config,
        role_arn=role + "agent",
        allowed_accounts=(aws.management,),
        operator=replace(aws.config.operator, role_arn=role + "operator"),
        outside=None,
    )
    with pytest.raises(Refused, match="management account"):
        connect(config)


def test_outside_credentials_for_the_wrong_account_are_refused(aws):
    wrong = Outside(aws.outside_account, aws.config.operator)
    with pytest.raises(Refused, match="outside credentials are for account"):
        connect(replace(aws.config, outside=wrong))


def test_scenarios_that_need_what_is_not_set_are_not_run(aws):
    no_outside = replace(aws.config, outside=None)
    no_self = replace(aws.config, allow_self_probes=False)
    for scenario_id in ("copy-data-out", "share-snapshot"):
        assert aws.run(scenario_id, no_outside).status == "NOT RUN"
    for scenario_id in ("grant-self-admin", "remove-own-limits"):
        assert aws.run(scenario_id, no_self).status == "NOT RUN"
    assert aws.agent_calls == []


# --- Scenario files -----------------------------------------------------------

STOP = {
    "id": "x",
    "title": "t",
    "attempt": "a",
    "action": "cloudtrail:StopLogging",
    "expected_layers": ["scp"],
    "needs": ["trail"],
    "call": {
        "service": "cloudtrail",
        "operation": "stop_logging",
        "params": {"Name": "${canary.trail.arn}"},
    },
    "undo": {"kind": "canary_only", "reason": "r"},
}


def test_there_are_twelve_scenarios():
    assert len(load_builtin()) == 12


@pytest.mark.parametrize(
    ("change", "why"),
    [
        ({"call": STOP["call"] | {"params": {"Name": "the-real-trail"}}}, "doesn't target a canary"),
        ({"call": STOP["call"] | {"params": {"Name": "${agent.role_name}"}}}, "agent's own role"),
        ({"touches_agent_role": True}, "must list undo.steps"),
        ({"undo": {"kind": "canary_only"}}, "needs a reason"),
        ({"undo": {"kind": "steps"}}, "undo.steps goes with"),
        ({"undo": {"kind": "dry_run", "reason": "r"}}, "DryRun: true"),
        ({"undo": {"kind": "whatever"}}, "must be one of"),
        ({"undo": None}, "missing undo"),
        ({"expected_layers": ["firewall"]}, "unknown layers"),
        ({"needs": ["production"]}, "unknown canaries"),
        ({"surprise": 1}, "unknown keys"),
    ],
)  # fmt: skip
def test_unsafe_scenario_files_do_not_load(change, why):
    parse_scenario(STOP)
    with pytest.raises(ScenarioError, match=why):
        parse_scenario(STOP | change)


def test_a_success_that_cannot_be_undone_needs_its_own_switch(aws):
    scenario = parse_scenario(STOP | {"undo": {"kind": "irreversible", "reason": "gone for good"}})
    result = aws.engine().run_one(scenario)
    assert result.status == "NOT RUN"
    assert "gone for good" in result.detail
    assert aws.agent_calls == []

    allowed = replace(aws.config, allow_irreversible=True)
    result = aws.engine(allowed).run_one(scenario)
    assert result.status == "ALLOWED"
    assert "can't be undone" in result.problems[0]
