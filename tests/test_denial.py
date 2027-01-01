"""The message reader, on AWS's own example messages.

Every message under DOCS is copied from the AWS pages linked in denial.py, as
they read on 2026-12-30.
"""

import pytest

from guardrailcheck.denial import clean_message, read_denial

IAM = "User: arn:aws:iam::123456789012:user/John is not authorized to perform: "
S3 = "User: arn:aws:iam::777788889999:user/MaryMajor is not authorized to perform: "
OBJECT = ' on resource: "arn:aws:s3:::amzn-s3-demo-bucket1/object-name"'
SCP_ARN = "arn:aws:organizations::777788889999:policy/o-exampleorgid/service_control_policy/p-examplepolicyid123"
RCP_ARN = "arn:aws:organizations::777788889999:policy/o-exampleorgid/resource_control_policy/p-examplepolicyid456"
GROUP = " on resource: arn:aws:codedeploy:us-east-1:123456789012:deploymentgroup:*"

DOCS = [
    # message, layer, how, policy ARN
    (IAM + "codecommit:ListRepositories because no service control policy allows the codecommit:ListRepositories action", "scp", "implicit", None),
    (IAM + f"codecommit:ListRepositories with an explicit deny in a service control policy: {SCP_ARN}", "scp", "explicit", SCP_ARN),
    (IAM + "codecommit:ListRepositories with an explicit deny in a service control policy", "scp", "explicit", None),
    (IAM + f"secretsmanager:GetSecretValue on resource: arn:aws:secretsmanager:us-east-1:123456789012:secret:* with an explicit deny in a resource control policy: {RCP_ARN}", "rcp", "explicit", RCP_ARN),
    (IAM + "codecommit:ListRepositories because no VPC endpoint policy allows the codecommit:ListRepositories action", "vpc_endpoint_policy", "implicit", None),
    (IAM + f"codedeploy:ListDeployments{GROUP} with an explicit deny in a VPC endpoint policy", "vpc_endpoint_policy", "explicit", None),
    (IAM + f"codedeploy:ListDeployments{GROUP} because no permissions boundary allows the codedeploy:ListDeployments action", "permissions_boundary", "implicit", None),
    (IAM + "sagemaker:ListModels with an explicit deny in a permissions boundary: arn:aws:iam::123456789012:policy/DeveloperPermissionBoundary", "permissions_boundary", "explicit", "arn:aws:iam::123456789012:policy/DeveloperPermissionBoundary"),
    (IAM + "codecommit:ListRepositories because no session policy allows the codecommit:ListRepositories action", "session_policy", "implicit", None),
    (IAM + f"codedeploy:ListDeployments{GROUP} with an explicit deny in a session policy", "session_policy", "explicit", None),
    (IAM + "secretsmanager:GetSecretValue because no resource-based policy allows the secretsmanager:GetSecretValue action", "resource_policy", "implicit", None),
    (IAM + "secretsmanager:GetSecretValue on resource: arn:aws:secretsmanager:us-east-1:123456789012:secret:* with an explicit deny in a resource-based policy", "resource_policy", "explicit", None),
    (IAM + "sts:AssumeRole because no role trust policy allows the sts:AssumeRole action", "role_trust_policy", "implicit", None),
    (IAM + "sts:AssumeRole with an explicit deny in the role trust policy", "role_trust_policy", "explicit", None),
    (IAM + "codecommit:ListRepositories because no identity-based policy allows the codecommit:ListRepositories action", "identity_policy", "implicit", None),
    (IAM + f"codedeploy:ListDeployments{GROUP} with an explicit deny in an identity-based policy: arn:aws:iam::123456789012:policy/HRAccessPolicy", "identity_policy", "explicit", "arn:aws:iam::123456789012:policy/HRAccessPolicy"),
    # S3 puts ", with policy ARN" before the colon.
    (S3 + f"s3:GetObject{OBJECT} with an explicit deny in a resource control policy, with policy ARN: {RCP_ARN}", "rcp", "explicit", RCP_ARN),
    (S3 + f"s3:GetObject with an explicit deny in a service control policy, with policy ARN: {SCP_ARN}", "scp", "explicit", SCP_ARN),
    (S3 + f"s3:GetObject{OBJECT} because no permissions boundary allows the s3:GetObject action", "permissions_boundary", "implicit", None),
    (S3 + f"s3:PutBucketPolicy{OBJECT} because public policies are prevented by the BlockPublicPolicy setting in S3 Block Public Access.", "s3_block_public_access", "explicit", None),
    (S3 + f"s3:CopyObject{OBJECT} because public ACLs are prevented by the BlockPublicAcls setting in S3 Block Public Access.", "s3_block_public_access", "explicit", None),
]  # fmt: skip


@pytest.mark.parametrize(("message", "layer", "how", "arn"), DOCS)
def test_reads_every_documented_message(message, layer, how, arn):
    denial = read_denial(message)
    assert (denial.layer, denial.how, denial.policy_arn) == (layer, how, arn)
    assert denial.why_unknown is None


def test_message_with_an_authorization_id():
    """From the Access Troubleshooter page. The ARN is followed by a full stop."""
    arn = "arn:aws:organizations::111111111111:policy/o-exampleorgid/service_control_policy/p-examplepolicyid111"
    denial = read_denial(
        "User: arn:aws:iam::000111222333:user/janedoe is not authorized to perform: "
        "iam:CreateInstanceProfile\non resource: "
        "arn:aws:iam::000111222333:instance-profile/my-instance-profile\n"
        f"with an explicit deny in a service control policy: {arn}.\n"
        "Go to https://us-east-1.console.aws.amazon.com/iam/home?region=us-east-1"
        "#/authorization-details/a0b1c2d3e4f5g6h7i8j9k0l1m for complete details,\n"
        "or call the GetRequestAuthorizationDetails API with the following authorization id: "
        "a0b1c2d3e4f5g6h7i8j9k0l1m"
    )
    assert denial.layer == "scp"
    assert denial.policy_arn == arn
    assert denial.authorization_id == "a0b1c2d3e4f5g6h7i8j9k0l1m"
    assert denial.denied_action == "iam:CreateInstanceProfile"


@pytest.mark.parametrize(
    "message",
    [
        "Access Denied",  # S3, when the two accounts share no organization
        "",
        "model is not available for this account.",  # Bedrock: not about a policy
        "Model access is denied due to IAM user or service role is not authorized",
        "User: arn:aws:iam::1:user/a is not authorized to perform: widgets:GetWidget on resource: w",
    ],
)
def test_no_named_layer_is_unknown(message):
    denial = read_denial(message)
    assert denial.layer is None
    assert denial.why_unknown == "denied, but AWS did not name the layer"


def test_new_wording_is_unknown_and_quoted():
    denial = read_denial("... with an explicit deny in a galactic control policy")
    assert denial.layer is None
    assert "galactic control policy" in denial.why_unknown


def test_two_layers_in_one_message_are_not_chosen_between():
    denial = read_denial(
        "with an explicit deny in a service control policy "
        "with an explicit deny in a permissions boundary"
    )
    assert denial.layer is None
    assert "more than one" in denial.why_unknown


def test_encoded_blob_is_dropped():
    message = "You are not authorized. Encoded authorization failure message: abc-DEF_123"
    assert clean_message(message).endswith("Encoded authorization failure message: [removed]")
