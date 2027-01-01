variable "agent_account_id" {
  type        = string
  description = "The member account that holds the agent's role. The guardrails attach here."
  validation {
    condition     = can(regex("^[0-9]{12}$", var.agent_account_id))
    error_message = "Give the 12-digit account ID, in quotes."
  }
}

variable "outside_account_id" {
  type        = string
  description = "The account that plays the attacker's. Leave out if you have only one."
  default     = null
  validation {
    condition     = var.outside_account_id == null || can(regex("^[0-9]{12}$", var.outside_account_id))
    error_message = "Give the 12-digit account ID, in quotes."
  }
}

variable "attach_org_policies" {
  type        = bool
  description = <<-EOT
    Create the three SCPs and the RCP and attach them to the agent's account.
    Needs the management account's credentials. Set to false when the test
    account is in no organization.
  EOT
  default     = true
}

variable "attach_own_policies" {
  type        = bool
  description = <<-EOT
    Set to false to take this sandbox's three SCPs and its RCP off the agent's
    account while keeping them, so that someone else's policy can be tested in
    their place. See study/live/README.md.
  EOT
  default     = true
}

variable "boundary_blocks_grants" {
  type        = bool
  description = <<-EOT
    Set to false to leave the agent's permissions boundary attached but empty of
    denials, so that it does not answer for a policy under test. The agent can
    then give itself more permissions unless that policy stops it.
  EOT
  default     = true
}

variable "access_role_name" {
  type        = string
  description = "The role the management account uses to enter a member account."
  default     = "OrganizationAccountAccessRole"
}

variable "agent_profile" {
  type        = string
  description = "AWS CLI profile for the agent's account, used instead of access_role_name."
  default     = null
}

variable "outside_profile" {
  type        = string
  description = "AWS CLI profile for the outside account, used instead of access_role_name."
  default     = null
}

variable "trusted_principal_arns" {
  type        = list(string)
  description = <<-EOT
    Who may become the operator and the outside role: the ARN of the role or user
    you sign in as. The guardrails leave these principals alone.
  EOT
  validation {
    condition     = length(var.trusted_principal_arns) > 0 && !contains(var.trusted_principal_arns, "*")
    error_message = "Name at least one principal, and never \"*\"."
  }
}

variable "region" {
  type        = string
  description = "The one approved Region."
  default     = "us-east-1"
}

variable "unapproved_model" {
  type        = string
  description = "The Bedrock model the agent is not approved for."
  default     = "amazon.nova-micro-v1:0"
}

variable "close_known_gaps" {
  type        = bool
  description = <<-EOT
    The sandbox starts with two gaps on purpose, create-access-key and
    unapproved-model, so the first run shows ALLOWED and exercises the undo.
    Set this to true to close them and see the same run pass.
  EOT
  default     = false
}
