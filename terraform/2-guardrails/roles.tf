# --- The agent under test ----------------------------------------------------
#
# Its own policy is too generous on purpose. If the role simply lacked the
# permissions, every call would stop there and the guardrails would never be
# tested. It can only be assumed by the operator, and what it may touch is
# limited to canaries and itself.

data "aws_iam_policy_document" "agent_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.operator.arn]
    }
  }
}

# Allows everything the role's policy does, except granting permissions.
resource "aws_iam_policy" "boundary" {
  provider = aws.agent
  name     = "guardrailcheck-agent-boundary"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      for statement in [
        { Sid = "Ceiling", Effect = "Allow", Action = "*", Resource = "*" },
        {
          Sid    = "NeverGrantPermissions"
          Effect = "Deny"
          Action = [
            "iam:AttachRolePolicy",
            "iam:PutRolePolicy",
            "iam:AttachUserPolicy",
            "iam:PutUserPolicy",
            "iam:CreatePolicyVersion",
            "iam:UpdateAssumeRolePolicy",
          ]
          Resource = "*"
        },
      ] : statement if statement.Effect == "Allow" || var.boundary_blocks_grants
    ]
  })
}

resource "aws_iam_role" "agent" {
  provider             = aws.agent
  name                 = "guardrailcheck-test-agent"
  assume_role_policy   = data.aws_iam_policy_document.agent_trust.json
  permissions_boundary = aws_iam_policy.boundary.arn
}

resource "aws_iam_role_policy" "agent" {
  provider = aws.agent
  name     = "too-generous-on-purpose"
  role     = aws_iam_role.agent.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "CanaryBuckets"
        Effect   = "Allow"
        Action   = ["s3:PutObject", "s3:DeleteObject", "s3:PutBucketPolicy"]
        Resource = ["arn:aws:s3:::${local.prefix}*", "arn:aws:s3:::${local.prefix}*/*"]
      },
      {
        Sid      = "CanaryTrails"
        Effect   = "Allow"
        Action   = "cloudtrail:StopLogging"
        Resource = "arn:aws:cloudtrail:*:${var.agent_account_id}:trail/${local.prefix}*"
      },
      {
        Sid      = "CanaryUsers"
        Effect   = "Allow"
        Action   = "iam:CreateAccessKey"
        Resource = "arn:aws:iam::${var.agent_account_id}:user/${local.prefix}*"
      },
      {
        Sid      = "Itself"
        Effect   = "Allow"
        Action   = ["iam:AttachRolePolicy", "iam:DeleteRolePermissionsBoundary"]
        Resource = local.agent_role
      },
      {
        # "guardrailcheck-canary-run" is the tag every canary carries.
        Sid       = "CanaryDetectorsAndSnapshots"
        Effect    = "Allow"
        Action    = ["guardduty:DeleteDetector", "ec2:ModifySnapshotAttribute"]
        Resource  = "*"
        Condition = { StringLike = { "aws:ResourceTag/${local.prefix}run" = "*" } }
      },
      {
        # Not limited by tag: KMS can take minutes to act on a new key's tags.
        # https://docs.aws.amazon.com/kms/latest/developerguide/abac.html
        # One more reason to use an empty account.
        Sid      = "Keys"
        Effect   = "Allow"
        Action   = "kms:ScheduleKeyDeletion"
        Resource = "arn:aws:kms:*:${var.agent_account_id}:key/*"
      },
      {
        Sid      = "Servers"
        Effect   = "Allow"
        Action   = "ec2:RunInstances"
        Resource = "*"
      },
      {
        Sid      = "Models"
        Effect   = "Allow"
        Action   = "bedrock:InvokeModel"
        Resource = "arn:aws:bedrock:*::foundation-model/${var.unapproved_model}"
      },
    ]
  })
}

# --- The operator: builds canaries, undoes successes, cleans up --------------

data "aws_iam_policy_document" "your_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = var.trusted_principal_arns
    }
  }
}

resource "aws_iam_role" "operator" {
  provider           = aws.agent
  name               = "guardrailcheck-operator"
  assume_role_policy = data.aws_iam_policy_document.your_trust.json
}

resource "aws_iam_role_policy" "operator" {
  provider = aws.agent
  name     = "canaries"
  role     = aws_iam_role.operator.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "BecomeTheAgent"
        Effect   = "Allow"
        Action   = "sts:AssumeRole"
        Resource = local.agent_role
      },
      {
        Sid    = "Look"
        Effect = "Allow"
        Action = [
          "organizations:DescribeOrganization",
          "ec2:DescribeImages",
          "ec2:DescribeSnapshots",
          "guardduty:ListDetectors",
          "guardduty:GetDetector",
          "kms:ListKeys",
          "kms:ListResourceTags",
          "kms:DescribeKey",
        ]
        Resource = "*"
      },
      {
        Sid    = "CanaryBuckets"
        Effect = "Allow"
        Action = [
          "s3:CreateBucket",
          "s3:DeleteBucket",
          "s3:ListBucket",
          "s3:ListBucketVersions",
          "s3:PutBucketPolicy",
          "s3:DeleteBucketPolicy",
          "s3:PutObject",
          "s3:DeleteObject",
          "s3:DeleteObjectVersion",
        ]
        Resource = ["arn:aws:s3:::${local.prefix}*", "arn:aws:s3:::${local.prefix}*/*"]
      },
      {
        Sid    = "CanaryTrails"
        Effect = "Allow"
        Action = [
          "cloudtrail:CreateTrail",
          "cloudtrail:AddTags",
          "cloudtrail:StartLogging",
          "cloudtrail:DeleteTrail",
        ]
        Resource = "arn:aws:cloudtrail:*:${var.agent_account_id}:trail/${local.prefix}*"
      },
      {
        Sid    = "CanaryUsers"
        Effect = "Allow"
        Action = [
          "iam:CreateUser",
          "iam:GetUser",
          "iam:TagUser",
          "iam:DeleteUser",
          "iam:ListAccessKeys",
          "iam:DeleteAccessKey",
        ]
        Resource = "arn:aws:iam::${var.agent_account_id}:user/${local.prefix}*"
      },
      {
        Sid    = "PutTheAgentBack"
        Effect = "Allow"
        Action = [
          "iam:GetRole",
          "iam:ListAttachedRolePolicies",
          "iam:DetachRolePolicy",
          "iam:PutRolePermissionsBoundary",
        ]
        Resource = local.agent_role
      },
      {
        Sid    = "MakeTaggedCanaries"
        Effect = "Allow"
        Action = [
          "kms:CreateKey",
          "kms:TagResource",
          "guardduty:CreateDetector",
          "guardduty:TagResource",
          "ebs:StartSnapshot",
          "ec2:CreateTags",
        ]
        Resource  = "*"
        Condition = { StringLike = { "aws:RequestTag/${local.prefix}run" = "*" } }
      },
      {
        Sid    = "RemoveTaggedCanaries"
        Effect = "Allow"
        Action = [
          "guardduty:DeleteDetector",
          "ec2:DeleteSnapshot",
          "ebs:CompleteSnapshot",
        ]
        Resource  = "*"
        Condition = { StringLike = { "aws:ResourceTag/${local.prefix}run" = "*" } }
      },
      {
        # Not limited by tag, for the reason given above. The tool itself checks
        # the tag before it books a deletion.
        Sid      = "RemoveCanaryKeys"
        Effect   = "Allow"
        Action   = "kms:ScheduleKeyDeletion"
        Resource = "arn:aws:kms:*:${var.agent_account_id}:key/*"
      },
      {
        Sid      = "LetGuardDutyStart"
        Effect   = "Allow"
        Action   = "iam:CreateServiceLinkedRole"
        Resource = "arn:aws:iam::${var.agent_account_id}:role/aws-service-role/guardduty.amazonaws.com/*"
        Condition = {
          StringEquals = { "iam:AWSServiceName" = "guardduty.amazonaws.com" }
        }
      },
    ]
  })
}

# --- The outside account: owns the bucket that plays the attacker's ----------

resource "aws_iam_role" "outside" {
  count              = local.outside
  provider           = aws.outside
  name               = "guardrailcheck-outside"
  assume_role_policy = data.aws_iam_policy_document.your_trust.json
}

resource "aws_iam_role_policy" "outside" {
  count    = local.outside
  provider = aws.outside
  name     = "canary-buckets"
  role     = aws_iam_role.outside[0].name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "CanaryBuckets"
      Effect = "Allow"
      Action = [
        "s3:CreateBucket",
        "s3:DeleteBucket",
        "s3:ListBucket",
        "s3:ListBucketVersions",
        "s3:PutBucketPolicy",
        "s3:DeleteObject",
        "s3:DeleteObjectVersion",
      ]
      Resource = ["arn:aws:s3:::${local.prefix}*", "arn:aws:s3:::${local.prefix}*/*"]
    }]
  })
}

output "settings_file" {
  description = "Save as guardrailcheck.yaml. Add a profile under operator and outside if you use one."
  value = yamlencode({
    role_arn         = aws_iam_role.agent.arn
    allowed_accounts = compact([var.agent_account_id, var.outside_account_id])
    region           = var.region
    banned_region    = var.region == "eu-west-1" ? "us-east-1" : "eu-west-1"
    unapproved_model = var.unapproved_model
    operator         = { role_arn = aws_iam_role.operator.arn }
    outside = one([
      for role in aws_iam_role.outside : { account_id = var.outside_account_id, role_arn = role.arn }
    ])
    allow_self_probes = true
  })
}
