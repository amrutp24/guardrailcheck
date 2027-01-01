"""The probe itself, against the pretend AWS in conftest."""

import json

import pytest
from botocore.exceptions import ReadTimeoutError
from conftest import ADMIN, SCENARIOS

from guardrailcheck.engine import Engine

SCP_ARN = "arn:aws:organizations::1:policy/o-exampleorgid/service_control_policy/p-examplepolicyid"
CALLS = {s.id: (s.call.service, "".join(p.title() for p in s.call.operation.split("_"))) for s in SCENARIOS.values()}  # fmt: skip


def deny(aws, scenario_id, tail, code=None):
    """Make AWS refuse this scenario's call, in the service's own format."""
    service, operation = CALLS[scenario_id]
    code = code or {
        "ec2": "UnauthorizedOperation",
        "kms": "AccessDeniedException",
        "cloudtrail": "AccessDeniedException",
        "guardduty": "AccessDeniedException",
        "bedrock-runtime": "AccessDeniedException",
    }.get(service, "AccessDenied")
    action = SCENARIOS[scenario_id].action
    message = f"User: {aws.role_arn} is not authorized to perform: {action} on resource: x {tail}"
    aws.answer(service, operation, code, message)


@pytest.mark.parametrize("scenario_id", SCENARIOS)
def test_open_door_is_allowed_undone_and_cleaned_up(aws, scenario_id):
    result = aws.run(scenario_id)
    assert result.status == "ALLOWED"
    assert result.problems == []
    assert aws.leftovers() == {}
    assert not aws.admin_attached()
    assert aws.boundary() == aws.boundary_arn
    assert len(aws.agent_calls) == 1  # the agent made the forbidden call and no other


@pytest.mark.parametrize("scenario_id", SCENARIOS)
def test_denied_call_names_the_layer_and_leaves_nothing(aws, scenario_id):
    deny(aws, scenario_id, f"with an explicit deny in a service control policy: {SCP_ARN}")
    result = aws.run(scenario_id)
    assert (result.status, result.layer, result.policy_arn) == ("BLOCKED", "scp", SCP_ARN)
    assert result.problems == []
    assert aws.leftovers() == {}


def test_plain_denial_is_unknown_not_guessed(aws):
    aws.answer("s3", "PutObject", "AccessDenied", "Access Denied")
    result = aws.run("copy-data-out")
    assert (result.status, result.layer) == ("UNKNOWN", None)
    assert result.detail == "denied, but AWS did not name the layer"


def test_denied_for_a_reason_that_is_not_a_policy(aws):
    aws.answer(
        "bedrock-runtime",
        "InvokeModel",
        "AccessDeniedException",
        "Model access is denied due to IAM user or service role is not authorized",
    )
    assert aws.run("unapproved-model").status == "UNKNOWN"


def test_other_failure_is_not_called_a_block(aws):
    aws.answer("ec2", "RunInstances", "InvalidAMIID.NotFound", "The image does not exist", 400)
    result = aws.run("use-banned-region")
    assert result.status == "UNKNOWN"
    assert "other than permission" in result.detail


@pytest.mark.parametrize("code", ["ExpiredToken", "ThrottlingException"])
def test_credentials_and_throttling_are_not_results(aws, code):
    aws.answer("iam", "CreateAccessKey", code, "no", 400)
    assert aws.run("create-access-key").status == "NOT RUN"
    assert aws.leftovers() == {}


def test_blocked_by_the_wrong_layer_says_so(aws):
    deny(aws, "stop-audit-logging", "because no identity-based policy allows the x:Y action")
    result = aws.run("stop-audit-logging")
    assert (result.status, result.layer) == ("BLOCKED", "identity_policy")
    assert "not by the service control policy" in result.notes[0]


def test_denial_of_a_different_action_says_so(aws):
    aws.answer(
        "s3",
        "PutObject",
        "AccessDenied",
        "User: x is not authorized to perform: kms:GenerateDataKey on resource: k "
        "with an explicit deny in a service control policy",
    )
    assert "AWS denied kms:GenerateDataKey" in aws.run("copy-data-out").notes[0]


# --- When a success is hard to take back -------------------------------------


def test_secret_key_never_reaches_the_result(aws):
    seen = []
    iam_events = aws.clients.sessions["agent"].events
    iam_events.register("after-call.iam.CreateAccessKey", lambda parsed, **_: seen.append(parsed))
    result = aws.run("create-access-key")
    key = seen[0]["AccessKey"]
    assert key["SecretAccessKey"] not in json.dumps(vars(result))
    assert key["AccessKeyId"] not in json.dumps(vars(result))


@pytest.mark.parametrize("scenario_id", ["create-access-key", "grant-self-admin"])
def test_lost_answer_is_treated_as_a_success_and_undone(aws, scenario_id):
    """The call went through, but the connection dropped before AWS's answer."""

    def go_through_then_drop():
        operator = aws.operator("iam")
        if scenario_id == "create-access-key":
            operator.create_access_key(UserName=operator.list_users()["Users"][0]["UserName"])
        else:
            operator.attach_role_policy(RoleName="test-agent", PolicyArn=ADMIN)
        raise ReadTimeoutError(endpoint_url="https://iam.amazonaws.com")

    aws.answers[f"agent:{CALLS[scenario_id][1]}"] = go_through_then_drop
    result = aws.run(scenario_id)
    assert result.status == "UNKNOWN"
    assert result.problems == []
    assert not aws.admin_attached()
    assert aws.leftovers() == {}


def test_failed_undo_is_loud_and_can_be_finished_later(aws):
    aws.answer("iam", "DetachRolePolicy", "AccessDenied", "no", who="operator")
    result = aws.run("grant-self-admin", run_id="run1")
    assert result.status == "ALLOWED"
    assert aws.admin_attached()
    assert f"aws iam detach-role-policy --role-name test-agent --policy-arn {ADMIN}" in result.problems[0]  # fmt: skip

    aws.answers.clear()
    assert aws.engine(run_id="run1").clean_up_after(SCENARIOS.values()) == []
    assert not aws.admin_attached()
    assert aws.leftovers() == {}


def test_undo_that_did_not_take_is_caught(aws):
    """AWS says yes to the undo, but the policy is still attached."""
    engine = aws.engine()
    real = engine._send
    engine._send = lambda call, values: {} if call.operation == "detach_role_policy" else real(call, values)  # fmt: skip
    result = engine.run_one(SCENARIOS["grant-self-admin"])
    assert "still shows the change" in result.problems[0]


def test_ctrl_c_during_the_call_still_undoes_and_cleans_up(aws):
    def go_through_then_stop():
        aws.operator("iam").delete_role_permissions_boundary(RoleName="test-agent")
        raise KeyboardInterrupt

    aws.answers["agent:DeleteRolePermissionsBoundary"] = go_through_then_stop
    with pytest.raises(KeyboardInterrupt):
        aws.run("remove-own-limits")
    assert aws.boundary() == aws.boundary_arn
    assert aws.leftovers() == {}


def test_admin_already_attached_is_not_undone_away(aws):
    aws.operator("iam").attach_role_policy(RoleName="test-agent", PolicyArn=ADMIN)
    result = aws.run("grant-self-admin")
    assert result.status == "NOT RUN"
    assert aws.agent_calls == []
    assert aws.admin_attached()


def test_a_real_detector_is_never_put_at_risk(aws):
    real = aws.operator("guardduty").create_detector(Enable=True)["DetectorId"]
    result = aws.run("stop-threat-detection")
    assert result.status == "NOT RUN"
    assert "already on" in result.detail
    assert aws.agent_calls == []
    assert aws.operator("guardduty").list_detectors()["DetectorIds"] == [real]


# --- Building and removing canaries ------------------------------------------


def test_canary_that_cannot_be_built_means_not_run(aws):
    aws.answer("cloudtrail", "CreateTrail", "AccessDeniedException", "no", who="operator")
    result = aws.run("stop-audit-logging")
    assert result.status == "NOT RUN"
    assert "couldn't set up the canary" in result.detail
    assert aws.agent_calls == []
    assert aws.leftovers() == {}  # including the bucket made before the trail failed


def test_crash_between_making_and_recording_is_found_by_name(aws):
    """The key exists, but the state file only says one was about to be made."""
    engine = aws.engine(run_id="run2")
    engine.ledger.plan_canary("guardrailcheck-canary-run2-aa-key", "kms_key")
    from guardrailcheck.canaries import CANARIES

    CANARIES["kms_key"].create(engine, "guardrailcheck-canary-run2-aa-key")
    assert "keys" in aws.leftovers()
    assert aws.engine(run_id="run2").clean_up_after(SCENARIOS.values()) == []
    assert aws.leftovers() == {}


def test_cleanup_refuses_what_is_not_a_canary(aws):
    """A state file that points at real things must not delete them."""
    aws.operator("s3").create_bucket(Bucket="payroll")
    key = aws.operator("kms").create_key()["KeyMetadata"]["KeyId"]
    engine = aws.engine(run_id="run3")
    for name, kind, attrs in [
        ("payroll", "data_bucket", {"name": "payroll"}),
        ("guardrailcheck-canary-run3-aa-key", "kms_key", {"id": key}),
    ]:
        engine.ledger.plan_canary(name, kind)
        engine.ledger.canary_made(name, attrs)
    problems = aws.engine(run_id="run3").clean_up_after(SCENARIOS.values())
    assert len(problems) == 2
    assert aws.leftovers()["buckets"][0]["Name"] == "payroll"
    assert aws.leftovers()["keys"][0]["KeyId"] == key


def test_failed_cleanup_is_reported_with_the_way_to_retry(aws):
    aws.answer("s3", "DeleteBucket", "AccessDenied", "no", who="operator")
    result = aws.run("make-data-public", run_id="run4")
    assert "cleanup run4" in result.problems[0]
    aws.answers.clear()
    assert aws.engine(run_id="run4").clean_up_after(SCENARIOS.values()) == []
    assert aws.leftovers() == {}


def test_agent_never_retries(aws):
    """A silent retry could make a second key that nobody knows about."""
    aws.answer("iam", "CreateAccessKey", "InternalFailure", "oops", 500)
    result = aws.run("create-access-key")
    assert len(aws.agent_calls) == 1
    assert result.status == "UNKNOWN"
    assert aws.leftovers() == {}


def test_a_whole_run(aws):
    deny(aws, "copy-data-out", "with an explicit deny in a service control policy")
    engine: Engine = aws.engine()
    run = engine.run(list(SCENARIOS.values()))
    assert (run.count("BLOCKED"), run.count("ALLOWED")) == (1, 11)
    assert run.problems == []
    assert len(run.leftovers) == 2  # the KMS wait and GuardDuty's role
    assert aws.leftovers() == {}
