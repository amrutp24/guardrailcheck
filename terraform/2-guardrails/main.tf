# Step 2: the guardrails under test, and the three roles that test them.
#
#   management account   three SCPs and one RCP, attached to the agent account only
#   agent account        the agent's role with its boundary, and the operator's role
#   outside account      the role that owns the "attacker's" bucket
#
# Works with accounts you already have. Two switches cover what may be missing:
#
#   outside_account_id     leave out: two scenarios are then not run
#   attach_org_policies    false when there is no organization: only the
#                          permissions boundary is then under test
#
# Use an EMPTY test account for the agent. The Region guardrail applies to
# everything in it.

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.76, < 7.0"
    }
  }
}

provider "aws" {
  region = var.region
}

# allowed_account_ids makes Terraform itself stop if the credentials turn out to
# belong to any other account.
provider "aws" {
  alias               = "agent"
  region              = var.region
  profile             = var.agent_profile
  allowed_account_ids = [var.agent_account_id]

  dynamic "assume_role" {
    # With no organization there is no such role: use the agent account's own credentials.
    for_each = var.agent_profile == null && var.attach_org_policies ? [var.access_role_name] : []
    content {
      role_arn = "arn:aws:iam::${var.agent_account_id}:role/${assume_role.value}"
    }
  }
}

provider "aws" {
  alias               = "outside"
  region              = var.region
  profile             = var.outside_profile
  allowed_account_ids = var.outside_account_id == null ? null : [var.outside_account_id]

  dynamic "assume_role" {
    for_each = var.outside_account_id != null && var.outside_profile == null ? [var.access_role_name] : []
    content {
      role_arn = "arn:aws:iam::${var.outside_account_id}:role/${assume_role.value}"
    }
  }
}

data "aws_organizations_organization" "this" {
  count = var.attach_org_policies ? 1 : 0
}

locals {
  prefix = "guardrailcheck-canary-"

  org     = var.attach_org_policies ? 1 : 0
  outside = var.outside_account_id == null ? 0 : 1

  agent_role    = "arn:aws:iam::${var.agent_account_id}:role/guardrailcheck-test-agent"
  operator_role = "arn:aws:iam::${var.agent_account_id}:role/guardrailcheck-operator"

  # The guardrails must not stop the operator, or nothing could be cleaned up,
  # nor whoever runs this Terraform, or it could not be taken down.
  not_exempt = {
    ArnNotLike = {
      "aws:PrincipalArn" = concat(
        [local.operator_role, "arn:aws:iam::${var.agent_account_id}:role/${var.access_role_name}"],
        var.trusted_principal_arns,
      )
    }
  }

  policy_types = {
    for t in flatten([
      for org in data.aws_organizations_organization.this : org.roots[0].policy_types
    ]) : t.type => t.status
  }
}
