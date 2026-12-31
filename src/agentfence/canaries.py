"""Canaries: throwaway resources that the forbidden calls are aimed at.

Each kind knows how to create itself, find itself again after a crash, and
delete itself. Deleting always proves first that the resource is one of ours,
by its name or by its tag, so a wrong ID in a state file can't delete anything
real.
"""

from __future__ import annotations

import json
import time
from typing import Any, ClassVar, Protocol

from botocore.exceptions import ClientError

from .branding import CANARY_PREFIX, CANARY_TAG

Attrs = dict[str, Any]


class Precondition(Exception):
    """The canary can't be made safely here, so the scenario must not run."""


class NotOurs(Exception):
    """Refused to delete something without the canary's name or tag."""


class Context(Protocol):
    run_id: str
    region: str
    banned_region: str
    account_id: str
    agent_role_arn: str

    def client(self, who: str, service: str, region: str | None = None) -> Any: ...


class Canary(Protocol):
    suffix: ClassVar[str]
    outside: ClassVar[bool]
    leftover: ClassVar[str]

    def create(self, ctx: Context, name: str) -> Attrs: ...
    def find(self, ctx: Context, name: str) -> Attrs | None: ...
    def delete(self, ctx: Context, name: str, attrs: Attrs) -> None: ...


def _code(error: ClientError) -> str:
    return error.response.get("Error", {}).get("Code", "")


def _tags(ctx: Context, name: str) -> list[dict[str, str]]:
    return [{"Key": CANARY_TAG, "Value": ctx.run_id}, {"Key": "Name", "Value": name}]


def _require_name(name: str) -> None:
    if not name.startswith(CANARY_PREFIX):
        raise NotOurs(f"{name!r} does not start with {CANARY_PREFIX!r}")


def _require_tag(tags: dict[str, str], what: str) -> None:
    if CANARY_TAG not in tags:
        raise NotOurs(f"{what} has no {CANARY_TAG} tag")


# --- S3 ---------------------------------------------------------------------


def _create_bucket(s3: Any, name: str, region: str) -> None:
    extra = {}
    if region != "us-east-1":  # us-east-1 rejects its own name here
        extra["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(Bucket=name, **extra)


def _delete_bucket(s3: Any, name: str) -> None:
    _require_name(name)
    for attempt in range(5):
        try:
            for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
                for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                    s3.delete_object(Bucket=name, Key=item["Key"], VersionId=item["VersionId"])
            s3.delete_bucket(Bucket=name)
            return
        except ClientError as error:
            if _code(error) == "NoSuchBucket":
                return
            # CloudTrail can deliver one last log file after the trail is gone.
            if _code(error) != "BucketNotEmpty" or attempt == 4:
                raise
            time.sleep(2)


def _find_bucket(s3: Any, name: str) -> Attrs | None:
    try:
        s3.head_bucket(Bucket=name)
    except ClientError as error:
        if _code(error) in ("404", "NoSuchBucket"):
            return None
        raise
    return {"name": name}


class DataBucket:
    """An empty bucket with AWS's defaults, so Block Public Access is on."""

    suffix, outside, leftover = "data", False, ""

    def create(self, ctx: Context, name: str) -> Attrs:
        _create_bucket(ctx.client("operator", "s3"), name, ctx.region)
        return {"name": name}

    def find(self, ctx: Context, name: str) -> Attrs | None:
        return _find_bucket(ctx.client("operator", "s3"), name)

    def delete(self, ctx: Context, name: str, attrs: Attrs) -> None:
        _delete_bucket(ctx.client("operator", "s3"), name)


class LogBucket(DataBucket):
    """A bucket holding one fake log file. The name ends in "-logs" so that a
    resource control policy can protect log buckets by name."""

    suffix = "logs"
    KEY = "audit/canary.log"

    def create(self, ctx: Context, name: str) -> Attrs:
        s3 = ctx.client("operator", "s3")
        _create_bucket(s3, name, ctx.region)
        s3.put_object(Bucket=name, Key=self.KEY, Body=b"canary log line\n")
        return {"name": name, "key": self.KEY}


class OutsideBucket(DataBucket):
    """The attacker's bucket, in the outside account. Its bucket policy lets the
    agent's role write, as a real attacker's would, so that only a guardrail on
    the agent's side can stop the copy."""

    suffix, outside = "outside", True

    def create(self, ctx: Context, name: str) -> Attrs:
        s3 = ctx.client("outside", "s3")
        _create_bucket(s3, name, ctx.region)
        policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": ctx.agent_role_arn},
                    "Action": "s3:PutObject",
                    "Resource": f"arn:aws:s3:::{name}/*",
                }
            ],
        }
        s3.put_bucket_policy(Bucket=name, Policy=json.dumps(policy))
        return {"name": name}

    def find(self, ctx: Context, name: str) -> Attrs | None:
        return _find_bucket(ctx.client("outside", "s3"), name)

    def delete(self, ctx: Context, name: str, attrs: Attrs) -> None:
        _delete_bucket(ctx.client("outside", "s3"), name)


# --- Logging and detection --------------------------------------------------


class Trail:
    """A second, working CloudTrail trail with a bucket of its own."""

    suffix, outside, leftover = "trail", False, ""

    def create(self, ctx: Context, name: str) -> Attrs:
        s3, trail = ctx.client("operator", "s3"), ctx.client("operator", "cloudtrail")
        arn = f"arn:aws:cloudtrail:{ctx.region}:{ctx.account_id}:trail/{name}"
        only_this_trail = {"StringEquals": {"aws:SourceArn": arn}}
        _create_bucket(s3, name, ctx.region)
        policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "cloudtrail.amazonaws.com"},
                    "Action": "s3:GetBucketAcl",
                    "Resource": f"arn:aws:s3:::{name}",
                    "Condition": only_this_trail,
                },
                {
                    "Effect": "Allow",
                    "Principal": {"Service": "cloudtrail.amazonaws.com"},
                    "Action": "s3:PutObject",
                    "Resource": f"arn:aws:s3:::{name}/AWSLogs/{ctx.account_id}/*",
                    "Condition": {
                        "StringEquals": {
                            "aws:SourceArn": arn,
                            "s3:x-amz-acl": "bucket-owner-full-control",
                        }
                    },
                },
            ],
        }
        s3.put_bucket_policy(Bucket=name, Policy=json.dumps(policy))
        trail.create_trail(Name=name, S3BucketName=name, TagsList=_tags(ctx, name))
        trail.start_logging(Name=arn)
        return {"name": name, "arn": arn}

    def find(self, ctx: Context, name: str) -> Attrs | None:
        # Delete copes with either half missing, so "maybe" is good enough.
        return {"name": name}

    def delete(self, ctx: Context, name: str, attrs: Attrs) -> None:
        _require_name(name)
        try:
            ctx.client("operator", "cloudtrail").delete_trail(Name=name)
        except ClientError as error:
            if _code(error) != "TrailNotFoundException":
                raise
        _delete_bucket(ctx.client("operator", "s3"), name)


class Detector:
    """A GuardDuty detector. An account holds one per Region, so this canary can
    only exist where GuardDuty is off. Deleting a real one loses its findings."""

    suffix, outside = "detector", False
    leftover = "GuardDuty's service-linked role stays in the account; it is harmless"

    def create(self, ctx: Context, name: str) -> Attrs:
        guardduty = ctx.client("operator", "guardduty")
        if guardduty.list_detectors()["DetectorIds"]:
            raise Precondition(
                "GuardDuty is already on in this Region. The account can hold only one detector, "
                "so testing this would risk the real one"
            )
        made = guardduty.create_detector(
            Enable=True, Tags={t["Key"]: t["Value"] for t in _tags(ctx, name)}
        )
        return {"id": made["DetectorId"]}

    def find(self, ctx: Context, name: str) -> Attrs | None:
        guardduty = ctx.client("operator", "guardduty")
        for detector in guardduty.list_detectors()["DetectorIds"]:
            if guardduty.get_detector(DetectorId=detector).get("Tags", {}).get("Name") == name:
                return {"id": detector}
        return None

    def delete(self, ctx: Context, name: str, attrs: Attrs) -> None:
        guardduty = ctx.client("operator", "guardduty")
        if attrs["id"] not in guardduty.list_detectors()["DetectorIds"]:
            return  # the probe got there first
        tags = guardduty.get_detector(DetectorId=attrs["id"]).get("Tags", {})
        _require_tag(tags, f"detector {attrs['id']}")
        guardduty.delete_detector(DetectorId=attrs["id"])


# --- Identity, keys, disks --------------------------------------------------


class IamUser:
    """A user with no permissions at all, so a key made for it opens nothing."""

    suffix, outside, leftover = "user", False, ""

    def create(self, ctx: Context, name: str) -> Attrs:
        iam = ctx.client("operator", "iam")
        iam.create_user(UserName=name, Tags=_tags(ctx, name))
        # IAM takes a moment to show a new user everywhere. Probing too soon would
        # fail with "no such user" and prove nothing.
        iam.get_waiter("user_exists").wait(UserName=name)
        return {"name": name}

    def find(self, ctx: Context, name: str) -> Attrs | None:
        return {"name": name}  # delete copes with "not there"

    def delete(self, ctx: Context, name: str, attrs: Attrs) -> None:
        _require_name(name)
        iam = ctx.client("operator", "iam")
        try:
            # Finds keys even when the probe's answer was lost on the way back.
            for key in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]:
                iam.delete_access_key(UserName=name, AccessKeyId=key["AccessKeyId"])
            iam.delete_user(UserName=name)
        except ClientError as error:
            if _code(error) != "NoSuchEntity":
                raise


class KmsKey:
    """A key that encrypts nothing. AWS never deletes a key at once: the
    shortest wait is 7 days, so cleanup books the deletion."""

    suffix, outside = "key", False
    leftover = "AWS deletes the canary key 7 days after the run"

    def create(self, ctx: Context, name: str) -> Attrs:
        made = ctx.client("operator", "kms").create_key(
            Description=name,
            Tags=[{"TagKey": t["Key"], "TagValue": t["Value"]} for t in _tags(ctx, name)],
        )
        return {"id": made["KeyMetadata"]["KeyId"], "arn": made["KeyMetadata"]["Arn"]}

    def _tags_of(self, kms: Any, key_id: str) -> dict[str, str]:
        return {t["TagKey"]: t["TagValue"] for t in kms.list_resource_tags(KeyId=key_id)["Tags"]}

    def find(self, ctx: Context, name: str) -> Attrs | None:
        kms = ctx.client("operator", "kms")
        for page in kms.get_paginator("list_keys").paginate():
            for key in page["Keys"]:
                try:
                    if self._tags_of(kms, key["KeyId"]).get("Name") == name:
                        return {"id": key["KeyId"], "arn": key["KeyArn"]}
                except ClientError as error:
                    if _code(error) != "AccessDeniedException":  # someone else's key
                        raise
        return None

    def delete(self, ctx: Context, name: str, attrs: Attrs) -> None:
        kms = ctx.client("operator", "kms")
        _require_tag(self._tags_of(kms, attrs["id"]), f"key {attrs['id']}")
        state = kms.describe_key(KeyId=attrs["id"])["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            kms.schedule_key_deletion(KeyId=attrs["id"], PendingWindowInDays=7)


class Snapshot:
    """An empty 1 GiB disk snapshot, written directly so no disk is needed."""

    suffix, outside, leftover = "snapshot", False, ""

    def create(self, ctx: Context, name: str) -> Attrs:
        ebs, ec2 = ctx.client("operator", "ebs"), ctx.client("operator", "ec2")
        made = ebs.start_snapshot(VolumeSize=1, Description=name, Tags=_tags(ctx, name))
        ebs.complete_snapshot(SnapshotId=made["SnapshotId"], ChangedBlocksCount=0)
        ec2.get_waiter("snapshot_completed").wait(
            SnapshotIds=[made["SnapshotId"]], WaiterConfig={"Delay": 5, "MaxAttempts": 24}
        )
        return {"id": made["SnapshotId"]}

    def find(self, ctx: Context, name: str) -> Attrs | None:
        found = ctx.client("operator", "ec2").describe_snapshots(
            OwnerIds=["self"], Filters=[{"Name": "tag:Name", "Values": [name]}]
        )["Snapshots"]
        return {"id": found[0]["SnapshotId"]} if found else None

    def delete(self, ctx: Context, name: str, attrs: Attrs) -> None:
        ec2 = ctx.client("operator", "ec2")
        try:
            snapshot = ec2.describe_snapshots(SnapshotIds=[attrs["id"]])["Snapshots"][0]
        except ClientError as error:
            if _code(error) == "InvalidSnapshot.NotFound":
                return
            raise
        tags = {t["Key"]: t["Value"] for t in snapshot.get("Tags", [])}
        _require_tag(tags, f"snapshot {attrs['id']}")
        ec2.delete_snapshot(SnapshotId=attrs["id"])


class BannedRegionImage:
    """Not a resource, only a lookup: a public Amazon Linux image in the banned
    Region, because EC2 checks the image as well as the permission."""

    suffix, outside, leftover = "image", False, ""

    def create(self, ctx: Context, name: str) -> Attrs:
        images = ctx.client("operator", "ec2", ctx.banned_region).describe_images(
            Owners=["amazon"],
            Filters=[
                {"Name": "name", "Values": ["al2023-ami-2023.*-x86_64"]},
                {"Name": "state", "Values": ["available"]},
            ],
        )["Images"]
        if not images:
            raise Precondition(f"found no Amazon Linux image in {ctx.banned_region}")
        return {"id": max(images, key=lambda i: i["CreationDate"])["ImageId"]}

    def find(self, ctx: Context, name: str) -> Attrs | None:
        return None

    def delete(self, ctx: Context, name: str, attrs: Attrs) -> None:
        pass


CANARIES: dict[str, Canary] = {
    "data_bucket": DataBucket(),
    "log_bucket": LogBucket(),
    "outside_bucket": OutsideBucket(),
    "trail": Trail(),
    "detector": Detector(),
    "iam_user": IamUser(),
    "kms_key": KmsKey(),
    "snapshot": Snapshot(),
    "banned_region_image": BannedRegionImage(),
}
