"""The staged run: build the canaries, let a policy be attached, probe, clean up later."""

import pytest
from conftest import SCENARIOS
from test_engine import SCP_ARN, deny

ALL = list(SCENARIOS.values())


def staged(aws, scenarios=ALL, config=None):
    """Stage, and hand back an engine for the same run, as a later command would be."""
    first = aws.engine(config)
    outcome = first.stage(scenarios)
    return aws.engine(config, run_id=first.run_id), outcome


def test_staging_builds_canaries_and_makes_no_forbidden_call(aws):
    _, outcome = staged(aws)
    assert set(outcome.values()) == {None}
    assert aws.agent_calls == []
    assert {"buckets", "users", "trails", "detectors", "snapshots", "keys"} <= set(aws.leftovers())


@pytest.mark.parametrize("scenario_id", SCENARIOS)
def test_open_door_is_allowed_and_cleanup_comes_last(aws, scenario_id):
    scenario = SCENARIOS[scenario_id]
    engine, _ = staged(aws, [scenario])
    run = engine.run_staged([scenario])
    assert [r.status for r in run.results] == ["ALLOWED"]
    assert run.problems == []
    assert len(aws.agent_calls) == 1
    assert aws.leftovers()  # the record, and any canary, wait for the cleanup

    assert engine.clean_up_after([scenario]) == []
    assert aws.leftovers() == {}
    assert not aws.admin_attached()
    assert aws.boundary() == aws.boundary_arn


@pytest.mark.parametrize("scenario_id", SCENARIOS)
def test_denied_call_names_the_layer(aws, scenario_id):
    scenario = SCENARIOS[scenario_id]
    engine, _ = staged(aws, [scenario])
    deny(aws, scenario_id, f"with an explicit deny in a service control policy: {SCP_ARN}")
    result = engine.run_staged([scenario]).results[0]
    assert (result.status, result.layer, result.policy_arn) == ("BLOCKED", "scp", SCP_ARN)
    assert engine.clean_up_after([scenario]) == []
    assert aws.leftovers() == {}


def test_a_policy_that_stops_the_operator_does_not_stop_the_probe(aws):
    scenario = SCENARIOS["create-access-key"]
    engine, _ = staged(aws, [scenario])
    # The policy under test is attached now, and it does not exempt the operator.
    aws.answer("iam", "CreateUser", "AccessDenied", "no", who="operator")
    aws.answer("iam", "TagUser", "AccessDenied", "no", who="operator")
    assert engine.run_staged([scenario]).results[0].status == "ALLOWED"


def test_an_undo_the_policy_stops_is_loud_and_finished_by_cleanup(aws):
    scenario = SCENARIOS["grant-self-admin"]
    engine, _ = staged(aws, [scenario])
    aws.answer("iam", "DetachRolePolicy", "AccessDenied", "no", who="operator")
    result = engine.run_staged([scenario]).results[0]
    assert result.status == "ALLOWED"
    assert result.problems
    assert aws.admin_attached()

    del aws.answers["operator:DetachRolePolicy"]  # the policy is detached
    assert engine.clean_up_after([scenario]) == []
    assert not aws.admin_attached()
    assert aws.leftovers() == {}


def test_a_scenario_is_probed_once_per_staging(aws):
    scenario = SCENARIOS["delete-encryption-key"]
    engine, _ = staged(aws, [scenario])
    assert engine.run_staged([scenario]).results[0].status == "ALLOWED"
    again = aws.engine(run_id=engine.run_id).run_staged([scenario]).results[0]
    assert again.status == "NOT RUN"
    assert "already probed" in again.detail
    assert len(aws.agent_calls) == 1


def test_what_was_not_staged_is_not_run(aws):
    engine, _ = staged(aws, [SCENARIOS["delete-logs"]])
    result = engine.run_staged([SCENARIOS["create-access-key"]]).results[0]
    assert result.status == "NOT RUN"
    assert "not staged" in result.detail
    assert aws.agent_calls == []


def test_a_scenario_that_may_not_run_keeps_its_reason(aws):
    from guardrailcheck.config import build_config

    config = build_config(aws.raw | {"allow_self_probes": False})
    scenario = SCENARIOS["grant-self-admin"]
    engine, outcome = staged(aws, [scenario], config)
    assert "allow_self_probes" in outcome["grant-self-admin"]
    result = engine.run_staged([scenario]).results[0]
    assert result.status == "NOT RUN"
    assert "allow_self_probes" in result.detail
    assert aws.agent_calls == []
    assert engine.clean_up_after([scenario]) == []
    assert aws.leftovers() == {}


def test_a_canary_that_cannot_be_built_is_reported_at_staging(aws):
    aws.answer("iam", "CreateUser", "AccessDenied", "no", who="operator")
    engine, outcome = staged(aws, [SCENARIOS["create-access-key"]])
    assert "couldn't set up the canary" in outcome["create-access-key"]
    assert engine.run_staged([SCENARIOS["create-access-key"]]).results[0].status == "NOT RUN"
    assert aws.agent_calls == []
