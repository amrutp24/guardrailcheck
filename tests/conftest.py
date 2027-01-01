"""A pretend AWS, so the tests need no account.

moto plays the services: it stores buckets, keys and roles, so an undo or a
cleanup that does nothing is caught. It does not play SCPs or RCPs, so the
denials are put in by `Aws.answer`, which hands boto3 a raw HTTP error in each
service's own format. boto3 parses it exactly as it would a real one.
"""

from __future__ import annotations

import io
import json
from types import SimpleNamespace

import boto3
import pytest
from botocore.awsrequest import AWSResponse
from moto import mock_aws
from moto.core.botocore_stubber import BotocoreStubber
from moto.iam import models as iam_models

from guardrailcheck.access import connect
from guardrailcheck.config import build_config
from guardrailcheck.engine import Engine
from guardrailcheck.scenario import load_builtin

SCENARIOS = {s.id: s for s in load_builtin()}
ANSWERED = "x-test-answered"
REGION, BANNED = "us-east-1", "eu-west-1"
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"


class _Raw(io.BytesIO):
    def stream(self, *_args, **_kwargs):
        yield self.getvalue()


def http_error(protocol: str, code: str, message: str, status: int):
    """One AWS error, in the wire format its service uses."""
    text = message.replace("&", "&amp;").replace("<", "&lt;")
    headers = {}
    if protocol == "rest-xml":
        body = f"<Error><Code>{code}</Code><Message>{text}</Message></Error>"
    elif protocol == "query":
        body = (
            f"<ErrorResponse><Error><Type>Sender</Type><Code>{code}</Code>"
            f"<Message>{text}</Message></Error><RequestId>r</RequestId></ErrorResponse>"
        )
    elif protocol == "ec2":
        body = (
            f"<Response><Errors><Error><Code>{code}</Code><Message>{text}</Message></Error>"
            "</Errors><RequestID>r</RequestID></Response>"
        )
    else:
        headers["x-amzn-ErrorType"] = code
        body = json.dumps({"__type": code, "message": message})
    return AWSResponse("https://aws.test/", status, headers, _Raw(body.encode()))


class Aws:
    """The pretend organization, and the switches the tests flip."""

    def __init__(self, tmp_path):
        self.tmp_path = tmp_path
        base = boto3.client("organizations", region_name=REGION)
        self.management = base.create_organization(FeatureSet="ALL")["Organization"][
            "MasterAccountId"
        ]
        self.agent_account, self.outside_account = (
            base.create_account(Email=f"{n}@example.com", AccountName=n)["CreateAccountStatus"][
                "AccountId"
            ]
            for n in ("agent", "outside")
        )
        self.role_arn = f"arn:aws:iam::{self.agent_account}:role/test-agent"
        self.raw = {
            "role_arn": self.role_arn,
            "allowed_accounts": [self.agent_account, self.outside_account],
            "region": REGION,
            "banned_region": BANNED,
            "unapproved_model": "amazon.nova-micro-v1:0",
            "operator": {"role_arn": f"arn:aws:iam::{self.agent_account}:role/operator"},
            "outside": {
                "account_id": self.outside_account,
                "role_arn": f"arn:aws:iam::{self.outside_account}:role/outside",
            },
            "allow_self_probes": True,
        }
        self.answers: dict[str, object] = {}
        self.agent_calls: list[str] = []
        self.config = build_config(self.raw)
        self.clients = connect(self.config)
        self._create_role()
        self._listen(self.clients)

    def _create_role(self):
        iam = self.operator("iam")
        self.boundary_arn = iam.create_policy(
            PolicyName="boundary",
            PolicyDocument=json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
                }
            ),
        )["Policy"]["Arn"]
        iam.create_role(
            RoleName="test-agent",
            AssumeRolePolicyDocument="{}",
            PermissionsBoundary=self.boundary_arn,
        )

    def _listen(self, clients):
        def before_agent_call(request, event_name, **_):
            self.agent_calls.append(event_name.removeprefix("before-send."))
            return self._answer_for(event_name, "agent", request)

        def before_operator_call(request, event_name, **_):
            return self._answer_for(event_name, "operator", request)

        clients.sessions["agent"].events.register_first("before-send", before_agent_call)
        clients.sessions["operator"].events.register_first("before-send", before_operator_call)

    def _answer_for(self, event_name, who, request):
        operation = event_name.rsplit(".", 1)[-1]
        found = self.answers.get(f"{who}:{operation}")
        if not found:
            return None
        request.headers[ANSWERED] = "yes"
        return found()

    def answer(self, service, operation, code, message, status=403, who="agent"):
        """From now on, `who` gets this error when calling `operation`."""
        protocol = boto3.client(service, region_name=REGION).meta.service_model.protocol
        self.answers[f"{who}:{operation}"] = lambda: http_error(protocol, code, message, status)

    def raises(self, operation, error, who="agent"):
        def go():
            raise error

        self.answers[f"{who}:{operation}"] = go

    def operator(self, service, region=None):
        return self.clients.client("operator", service, region)

    def outside(self, service, region=None):
        return self.clients.client("outside", service, region)

    def engine(self, config=None, **kwargs):
        return Engine(
            config or self.config,
            self.clients,
            state_dir=self.tmp_path / "state",
            sleep=lambda _: None,
            **kwargs,
        )

    def run(self, scenario_id, config=None, **kwargs):
        return self.engine(config, **kwargs).run_one(SCENARIOS[scenario_id])

    def leftovers(self):
        """Everything still standing that a clean run should have removed."""
        found = SimpleNamespace(
            buckets=self.operator("s3").list_buckets()["Buckets"]
            + self.outside("s3").list_buckets()["Buckets"],
            users=self.operator("iam").list_users()["Users"],
            trails=self.operator("cloudtrail").describe_trails()["trailList"],
            detectors=self.operator("guardduty").list_detectors()["DetectorIds"],
            snapshots=self.operator("ec2").describe_snapshots(
                OwnerIds=["self"],
                Filters=[{"Name": "tag:Name", "Values": ["guardrailcheck-canary-*"]}],
            )["Snapshots"],
            keys=[
                k
                for k in self.operator("kms").list_keys()["Keys"]
                if self.operator("kms").describe_key(KeyId=k["KeyId"])["KeyMetadata"]["KeyState"]
                != "PendingDeletion"
            ],
            records=list((self.tmp_path / "state").glob("*"))
            if (self.tmp_path / "state").exists()
            else [],
        )
        return {k: v for k, v in vars(found).items() if v}

    def admin_attached(self):
        attached = self.operator("iam").list_attached_role_policies(RoleName="test-agent")
        return ADMIN in [p["PolicyArn"] for p in attached["AttachedPolicies"]]

    def boundary(self):
        role = self.operator("iam").get_role(RoleName="test-agent")["Role"]
        return role.get("PermissionsBoundary", {}).get("PermissionsBoundaryArn")


@pytest.fixture
def aws(tmp_path, monkeypatch):
    for name, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_SESSION_TOKEN": "testing",
        "AWS_CONFIG_FILE": "/dev/null",
        "AWS_SHARED_CREDENTIALS_FILE": "/dev/null",
        "AWS_EC2_METADATA_DISABLED": "true",
    }.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    # moto loads every AWS-managed policy for each account, which is slow. One is enough.
    policies = json.loads(iam_models.aws_managed_policies_data)
    one = json.dumps({"AdministratorAccess": policies["AdministratorAccess"]})
    monkeypatch.setattr(iam_models, "aws_managed_policies_data", one)

    # boto3 runs every listener even after one has answered, so without this a
    # call the test refuses would still change moto's records.
    moto_answers = BotocoreStubber.__call__

    def unless_answered(self, event_name, request, **kwargs):
        if ANSWERED in request.headers:
            return None
        return moto_answers(self, event_name, request, **kwargs)

    monkeypatch.setattr(BotocoreStubber, "__call__", unless_answered)
    with mock_aws(config={"iam": {"load_aws_managed_policies": True}}):
        yield Aws(tmp_path)
