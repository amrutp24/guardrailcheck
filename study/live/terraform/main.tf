# Attaches one public collection's policies to the agent's account, for the
# live half of the study. Run it with the management account's credentials.
#
#   collection = "none"     nothing is attached (the state between two runs)
#   collection = "<name>"   the policies in ../policies/<name>/ are attached
#
# Changing the collection swaps the policies in one apply. Nothing here touches
# the agent's account itself: taking a policy off always works, whatever it denies.

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.76, < 7.0"
    }
  }
}

variable "management_account_id" {
  type        = string
  description = "The organization's management account. Terraform stops if the credentials belong to any other."
  validation {
    condition     = can(regex("^[0-9]{12}$", var.management_account_id))
    error_message = "Give the 12-digit account ID, in quotes."
  }
}

variable "agent_account_id" {
  type        = string
  description = "The sandbox account that holds the agent's role. The policies attach here and nowhere else."
  validation {
    condition     = can(regex("^[0-9]{12}$", var.agent_account_id))
    error_message = "Give the 12-digit account ID, in quotes."
  }
}

variable "collection" {
  type        = string
  description = "A folder name under ../policies, or \"none\"."
  default     = "none"
}

provider "aws" {
  region              = "us-east-1"
  allowed_account_ids = [var.management_account_id]
}

data "aws_organizations_organization" "this" {}

locals {
  folder = "${path.module}/../policies/${var.collection}"
  files = var.collection == "none" ? toset([]) : toset([
    for name in fileset(local.folder, "*.json") : name
    if startswith(name, "scp-") || startswith(name, "rcp-")
  ])
  fills = {
    agent_account_id      = var.agent_account_id
    management_account_id = var.management_account_id
    organization_id       = data.aws_organizations_organization.this.id
  }
}

resource "aws_organizations_policy" "under_test" {
  for_each = local.files

  name        = "study-${substr(var.collection, 0, 80)}-${trimsuffix(each.key, ".json")}"
  description = "A public policy under test. Safe to delete."
  type        = startswith(each.key, "rcp-") ? "RESOURCE_CONTROL_POLICY" : "SERVICE_CONTROL_POLICY"
  # Decoding and encoding again strips the whitespace, which counts toward AWS's size limit.
  content = jsonencode(jsondecode(templatefile("${local.folder}/${each.key}", local.fills)))

  lifecycle {
    precondition {
      condition     = data.aws_organizations_organization.this.master_account_id == var.management_account_id
      error_message = "These credentials are not the organization's management account."
    }
  }
}

resource "aws_organizations_policy_attachment" "agent_account" {
  for_each = local.files

  policy_id = aws_organizations_policy.under_test[each.key].id
  target_id = var.agent_account_id
}

check "collection_exists" {
  assert {
    condition     = var.collection == "none" || length(local.files) > 0
    error_message = "No scp-*.json or rcp-*.json under ../policies/${var.collection}."
  }
}

output "attached" {
  value = { for name, policy in aws_organizations_policy.under_test : name => policy.id }
}
