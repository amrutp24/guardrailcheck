"""Read AWS's own answer: was the call denied, and by which policy type?

The rule here is "never guess". A layer is returned only when AWS's message
names exactly one. Everything else is UNKNOWN, with the reason.

Wording checked on 2026-12-30 against:

* General format, one example per policy type
  https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_access-denied.html
* S3, which words the policy ARN differently (", with policy ARN: ...") and has
  its own Block Public Access messages
  https://docs.aws.amazon.com/AmazonS3/latest/userguide/troubleshoot-403-errors.html
* Messages that end with an authorization ID and a console link
  https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_access-denied-authorization-id.html
* Policy ARNs in messages, rolling out since early 2026
  https://aws.amazon.com/blogs/security/enhanced-access-denied-error-messages-with-policy-arns
* EC2's DryRunOperation and UnauthorizedOperation codes
  https://docs.aws.amazon.com/AWSEC2/latest/APIReference/errors-overview.html
* Bedrock denials that are not about a policy
  https://repost.aws/knowledge-center/bedrock-invokemodel-api-error
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# layer id -> how the report says it
LAYER_NAMES = {
    "scp": "service control policy",
    "rcp": "resource control policy",
    "permissions_boundary": "permissions boundary",
    "session_policy": "session policy",
    "identity_policy": "the role's own (identity-based) policy",
    "resource_policy": "resource-based policy",
    "vpc_endpoint_policy": "VPC endpoint policy",
    "role_trust_policy": "role trust policy",
    "s3_block_public_access": "S3 Block Public Access",
}

# AWS's words -> layer id
_AWS_TYPES = {
    "service control policy": "scp",
    "resource control policy": "rcp",
    "permissions boundary": "permissions_boundary",
    "session policy": "session_policy",
    "identity-based policy": "identity_policy",
    "resource-based policy": "resource_policy",
    "vpc endpoint policy": "vpc_endpoint_policy",
    "role trust policy": "role_trust_policy",
}
_TYPES = "|".join(re.escape(t) for t in _AWS_TYPES)

_EXPLICIT = re.compile(
    rf"with an explicit deny in (?:an?|the) ({_TYPES})"
    r"(?:(?:, with policy ARN)?: (arn:[^\s,]+))?",
    re.IGNORECASE,
)
_IMPLICIT = re.compile(rf"because no ({_TYPES}) allows the \S+ action", re.IGNORECASE)
_BLOCK_PUBLIC = re.compile(
    r"because public (?:policies|ACLs) are prevented by the \w+ setting"
    r" in S3 Block Public Access",
    re.IGNORECASE,
)
_UNRECOGNISED = re.compile(r"(with an explicit deny in .{0,60}|because no .{0,60} allows)", re.I)
_DENIED_ACTION = re.compile(r"is not authorized to perform: ([\w-]+:\w+)")
_AUTHORIZATION_ID = re.compile(r"authorization id: ([a-z0-9]+)", re.IGNORECASE)
_ENCODED = re.compile(r"(Encoded authorization failure message: )\S+")

# Error codes that mean "you may not do this".
DENIAL_CODES = {
    "AccessDenied",
    "AccessDeniedException",
    "UnauthorizedOperation",
    "Client.UnauthorizedOperation",
}
# EC2 says this when a dry run would have been allowed.
DRY_RUN_ALLOWED = "DryRunOperation"

# Error codes about the credentials or the pace, which say nothing about a policy.
CREDENTIAL_CODES = {
    "AuthFailure",
    "ExpiredToken",
    "ExpiredTokenException",
    "IncompleteSignature",
    "InvalidClientTokenId",
    "InvalidAccessKeyId",
    "RequestExpired",
    "SignatureDoesNotMatch",
    "UnrecognizedClientException",
}
THROTTLE_CODES = {
    "RequestLimitExceeded",
    "SlowDown",
    "Throttling",
    "ThrottlingException",
    "TooManyRequestsException",
}


@dataclass(frozen=True)
class Denial:
    layer: str | None  # a LAYER_NAMES key, or None when AWS did not name exactly one
    how: str | None = None  # "explicit" or "implicit"
    policy_arn: str | None = None
    denied_action: str | None = None  # the action AWS says it denied
    authorization_id: str | None = None
    why_unknown: str | None = None


def clean_message(message: str) -> str:
    """One line, without EC2's encoded blob (it holds the full request context)."""
    return _ENCODED.sub(r"\1[removed]", " ".join(message.split()))


def read_denial(message: str) -> Denial:
    """Turn an access-denied message into a layer, or into an honest unknown."""
    text = " ".join(message.split())
    action = _DENIED_ACTION.search(text)
    auth_id = _AUTHORIZATION_ID.search(text)
    extra = {
        "denied_action": action.group(1) if action else None,
        "authorization_id": auth_id.group(1) if auth_id else None,
    }

    found: list[tuple[str, str, str | None]] = []
    for m in _EXPLICIT.finditer(text):
        arn = m.group(2).rstrip(".") if m.group(2) else None
        found.append((_AWS_TYPES[m.group(1).lower()], "explicit", arn))
    for m in _IMPLICIT.finditer(text):
        found.append((_AWS_TYPES[m.group(1).lower()], "implicit", None))
    if _BLOCK_PUBLIC.search(text):
        found.append(("s3_block_public_access", "explicit", None))

    layers = {layer for layer, _, _ in found}
    if len(layers) == 1:
        layer, how, arn = found[0]
        return Denial(layer=layer, how=how, policy_arn=arn, **extra)
    if len(layers) > 1:
        why = "AWS's message names more than one policy type"
    elif odd := _UNRECOGNISED.search(text):
        why = f'AWS used wording this version does not know: "{odd.group(1)}"'
    else:
        why = "denied, but AWS did not name the layer"
    return Denial(layer=None, why_unknown=why, **extra)
