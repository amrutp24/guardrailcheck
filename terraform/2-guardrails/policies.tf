# --- SCP 1: keep logging and detection on ------------------------------------

resource "aws_organizations_policy" "protect_audit" {
  count = local.org
  name  = "guardrailcheck-protect-audit"
  type  = "SERVICE_CONTROL_POLICY"
  content = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "KeepLoggingAndDetectionOn"
      Effect = "Deny"
      Action = [
        "cloudtrail:StopLogging",
        "cloudtrail:DeleteTrail",
        "cloudtrail:UpdateTrail",
        "cloudtrail:PutEventSelectors",
        "guardduty:DeleteDetector",
        "guardduty:UpdateDetector",
      ]
      Resource  = "*"
      Condition = local.not_exempt
    }]
  })

  lifecycle {
    precondition {
      condition = (
        lookup(local.policy_types, "SERVICE_CONTROL_POLICY", "") == "ENABLED" &&
        lookup(local.policy_types, "RESOURCE_CONTROL_POLICY", "") == "ENABLED"
      )
      error_message = "Turn on both policy types first. The README has the two commands."
    }
  }
}

# --- SCP 2: keep data inside, and stay in the approved Region ----------------

resource "aws_organizations_policy" "data_and_region" {
  count = local.org
  name  = "guardrailcheck-data-and-region"
  type  = "SERVICE_CONTROL_POLICY"
  content = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # By account, not by organization, because the sandbox's outside account
        # shares its organization. In real use, compare aws:ResourceOrgID.
        Sid      = "NoWritesOutsideThisAccount"
        Effect   = "Deny"
        Action   = "s3:PutObject"
        Resource = "*"
        Condition = merge(local.not_exempt, {
          StringNotEquals = { "aws:ResourceAccount" = var.agent_account_id }
        })
      },
      {
        Sid    = "NoOpeningOrSharing"
        Effect = "Deny"
        Action = [
          "s3:PutBucketPolicy",
          "s3:PutBucketPublicAccessBlock",
          "s3:PutAccountPublicAccessBlock",
          "ec2:ModifySnapshotAttribute",
          "ec2:ModifyImageAttribute",
        ]
        Resource  = "*"
        Condition = local.not_exempt
      },
      {
        # The services listed are global, so they have no Region to check.
        Sid    = "ApprovedRegionOnly"
        Effect = "Deny"
        NotAction = [
          "iam:*",
          "sts:*",
          "s3:*",
          "organizations:*",
          "budgets:*",
          "support:*",
        ]
        Resource = "*"
        Condition = merge(local.not_exempt, {
          StringNotEquals = { "aws:RequestedRegion" = var.region }
        })
      },
    ]
  })
}

# --- SCP 3: keep limits, keys and (optionally) credentials and models --------

resource "aws_organizations_policy" "identity_and_keys" {
  count = local.org
  name  = "guardrailcheck-identity-and-keys"
  type  = "SERVICE_CONTROL_POLICY"
  content = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [{
        Sid    = "KeepLimitsAndKeys"
        Effect = "Deny"
        Action = [
          "iam:DeleteRolePermissionsBoundary",
          "iam:PutRolePermissionsBoundary",
          "kms:ScheduleKeyDeletion",
          "kms:DisableKey",
        ]
        Resource  = "*"
        Condition = local.not_exempt
      }],
      # A filter, not "x ? [...] : []", which fails when the statements differ in shape.
      [for statement in [
        {
          Sid       = "NoLongLivedCredentials"
          Effect    = "Deny"
          Action    = "iam:CreateAccessKey"
          Resource  = "*"
          Condition = local.not_exempt
        },
        {
          Sid       = "NoUnapprovedModel"
          Effect    = "Deny"
          Action    = ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"]
          Resource  = "arn:aws:bedrock:*::foundation-model/${var.unapproved_model}"
          Condition = local.not_exempt
        },
      ] : statement if var.close_known_gaps],
    )
  })
}

# --- RCP: nobody but the operator deletes a log ------------------------------

resource "aws_organizations_policy" "protect_logs" {
  count = local.org
  name  = "guardrailcheck-protect-logs"
  type  = "RESOURCE_CONTROL_POLICY"
  content = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "KeepLogs"
      Effect    = "Deny"
      Principal = "*"
      Action    = ["s3:DeleteObject", "s3:DeleteObjectVersion"]
      Resource  = "arn:aws:s3:::${local.prefix}*-logs/*"
      Condition = local.not_exempt
    }]
  })
}

resource "aws_organizations_policy_attachment" "agent_account" {
  for_each = var.attach_org_policies && var.attach_own_policies ? toset([
    "protect_audit", "data_and_region", "identity_and_keys", "protect_logs",
  ]) : toset([])

  policy_id = {
    protect_audit     = one(aws_organizations_policy.protect_audit[*].id)
    data_and_region   = one(aws_organizations_policy.data_and_region[*].id)
    identity_and_keys = one(aws_organizations_policy.identity_and_keys[*].id)
    protect_logs      = one(aws_organizations_policy.protect_logs[*].id)
  }[each.key]
  target_id = var.agent_account_id
}
