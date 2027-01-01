# Step 1, only if you are short of test accounts: a sandbox OU with one or two new
# member accounts, and a budget alert. Run with the management account's
# credentials, in your own organization only.
#
# Already have a test account? Leave its email out, list its ID under
# existing_account_ids so the budget covers it, and create only the other one.
# Already have both? Skip this step and give their IDs to step 2.

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.76, < 7.0" # 5.76 added resource control policies
    }
  }
}

provider "aws" {
  region = var.region
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "agent_account_email" {
  type        = string
  description = "To create the agent's account: an address no AWS account uses. name+agent@... works."
  default     = null
}

variable "outside_account_email" {
  type        = string
  description = "To create the outside account: another unused address."
  default     = null
}

variable "existing_account_ids" {
  type        = list(string)
  description = "Test accounts you already have, for the budget alert to cover."
  default     = []
}

variable "alert_email" {
  type        = string
  description = "Where the budget alert goes."
}

variable "monthly_budget_usd" {
  type    = number
  default = 10
}

data "aws_organizations_organization" "this" {}

resource "aws_organizations_organizational_unit" "sandbox" {
  name      = "guardrailcheck-sandbox"
  parent_id = data.aws_organizations_organization.this.roots[0].id
}

# A closed account stays on the books for 90 days, and its email can't be reused.
resource "aws_organizations_account" "agent" {
  count             = var.agent_account_email == null ? 0 : 1
  name              = "guardrailcheck-agent"
  email             = var.agent_account_email
  parent_id         = aws_organizations_organizational_unit.sandbox.id
  role_name         = "OrganizationAccountAccessRole"
  close_on_deletion = true
}

resource "aws_organizations_account" "outside" {
  count             = var.outside_account_email == null ? 0 : 1
  name              = "guardrailcheck-outside"
  email             = var.outside_account_email
  parent_id         = aws_organizations_organizational_unit.sandbox.id
  role_name         = "OrganizationAccountAccessRole"
  close_on_deletion = true
}

# Covers the sandbox accounts only.
resource "aws_budgets_budget" "sandbox" {
  name         = "guardrailcheck-sandbox"
  budget_type  = "COST"
  limit_amount = tostring(var.monthly_budget_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  cost_filter {
    name = "LinkedAccount"
    values = concat(
      aws_organizations_account.agent[*].id,
      aws_organizations_account.outside[*].id,
      var.existing_account_ids,
    )
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 50
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [var.alert_email]
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = [var.alert_email]
  }
}

output "agent_account_id" {
  value = one(aws_organizations_account.agent[*].id)
}

output "outside_account_id" {
  value = one(aws_organizations_account.outside[*].id)
}
