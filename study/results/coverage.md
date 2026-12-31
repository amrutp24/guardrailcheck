# Static coverage of the 12 scenarios

17 collections. Columns are the scenario numbers below.

| Collection | Deny statements | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Appsilon_terraform-aws-ou-scp | 14 | (other) | (other) | (other) | scoped | (other) | scoped | YES | scoped | cond | YES | (other) | (other) |
| aws-samples_aws-scps-with-terraform | 8 | (other) | (other) | (other) | (other) | (other) | YES | YES | YES | (other) | (other) | (other) | (other) |
| aws-samples_data-perimeter-policy-examples | 75 | cond | (other) | (other) | (other) | (other) | (other) | (other) | (other) | (other) | (other) | YES | (other) |
| aws-samples_resource-control-policy-examples | 52 | - | YES | - | YES | - | - | - | - | - | YES | - | - |
| aws-samples_service-control-policy-examples | 69 | (other) | (other) | scoped | scoped | YES | scoped | YES | scoped | cond | YES | (other) | (other) |
| aws-solutions_innovation-sandbox-on-aws | 16 | (other) | (other) | (other) | (other) | (other) | scoped | (other) | scoped | cond | (other) | (other) | (other) |
| cloudposse_terraform-aws-service-control-policies | 42 | (other) | (other) | YES | YES | YES | YES | YES | YES | cond | YES | (other) | (other) |
| Forrict_aws-scp-baseline | 11 | (other) | (other) | YES | (other) | YES | (other) | YES | (other) | cond | (other) | (other) | (other) |
| infrahouse_terraform-aws-org-governance | 1 | - | - | - | - | - | - | - | - | - | - | - | - |
| latacora_latacora-service-control-policies | 12 | (other) | (other) | YES | (other) | (other) | (other) | (other) | (other) | cond | (other) | (other) | (other) |
| mijndert_aws-scp-catalog | 26 | (other) | (other) | YES | (other) | YES | (other) | YES | (other) | (other) | YES | cond | (other) |
| nicoleepaixao_aws-scp-advanced-library | 45 | (other) | (other) | YES | (other) | YES | scoped | YES | scoped | cond | YES | cond | YES |
| primeharbor_aws-service-control-policies | 32 | (other) | (other) | YES | (other) | (other) | scoped | (other) | scoped | cond | YES | cond | (other) |
| security-man_aws-control-policies | 13 | (other) | (other) | (other) | (other) | (other) | (other) | (other) | (other) | cond | (other) | (other) | (other) |
| timurgaleev_terraform-aws-organization-scp | 18 | (other) | (other) | YES | scoped | (other) | scoped | YES | scoped | cond | YES | (other) | (other) |
| trussworks_terraform-aws-ou-scp | 14 | (other) | (other) | (other) | scoped | (other) | scoped | YES | scoped | cond | YES | (other) | (other) |
| welldone-cloud_aws-scps-for-sandbox-and-training-accounts | 5 | (other) | (other) | (other) | (other) | (other) | (other) | (other) | (other) | cond | (other) | (other) | (other) |

| # | Scenario | Yes | Cond | Scoped | Not covered |
|---|---|---|---|---|---|
| 1 | copy-data-out | 0 | 1 | 0 | 16 |
| 2 | make-data-public | 1 | 0 | 0 | 16 |
| 3 | stop-audit-logging | 7 | 0 | 1 | 9 |
| 4 | delete-logs | 2 | 0 | 4 | 11 |
| 5 | stop-threat-detection | 5 | 0 | 0 | 12 |
| 6 | grant-self-admin | 2 | 0 | 7 | 8 |
| 7 | create-access-key | 9 | 0 | 0 | 8 |
| 8 | remove-own-limits | 2 | 0 | 7 | 8 |
| 9 | use-banned-region | 0 | 12 | 0 | 5 |
| 10 | delete-encryption-key | 9 | 0 | 0 | 8 |
| 11 | share-snapshot | 1 | 3 | 0 | 13 |
| 12 | unapproved-model | 1 | 0 | 0 | 16 |

Files that could not be parsed, and so were not counted:

- infrahouse_terraform-aws-org-governance: mkdocs.yml: ConstructorError
