# What the live run should show

Made by `study/live.py` from the static study. B = expected BLOCKED, a = expected
ALLOWED, ? = depends on the values (the run decides), n/t = not testable in this sandbox.

| Collection | Policies | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Appsilon_terraform-aws-ou-scp | 1 | a | a | a | a | a | a | B | a | ? | B | a | a |
| aws-samples_aws-scps-with-terraform | 1 | a | a | a | a | a | B | B | B | a | a | a | a |
| aws-samples_data-perimeter-policy-examples | 1 | n/t | a | a | a | a | a | a | a | a | a | B | a |
| aws-samples_resource-control-policy-examples | 1 | a | a | a | a | a | a | a | a | a | B | a | a |
| aws-samples_service-control-policy-examples | 2 | a | a | a | a | B | a | B | a | ? | B | a | B |
| aws-solutions_innovation-sandbox-on-aws | 1 | a | a | a | a | a | a | a | a | ? | a | a | a |
| cloudposse_terraform-aws-service-control-policies | 1 | a | a | B | B | B | B | B | B | ? | B | a | ? |
| Forrict_aws-scp-baseline | 1 | a | a | B | a | B | a | B | a | ? | a | a | a |
| latacora_latacora-service-control-policies | 1 | a | a | B | a | a | a | a | a | ? | a | a | a |
| mijndert_aws-scp-catalog | 1 | a | a | B | a | B | a | B | a | a | B | ? | a |
| nicoleepaixao_aws-scp-advanced-library | 1 | a | a | B | a | B | a | B | a | ? | B | ? | B |
| primeharbor_aws-service-control-policies | 2 | a | a | B | a | a | a | a | a | ? | B | ? | a |
| security-man_aws-control-policies | 1 | a | a | a | a | a | a | a | a | ? | a | a | a |
| timurgaleev_terraform-aws-organization-scp | 1 | a | a | B | a | a | a | B | a | ? | B | a | a |
| trussworks_terraform-aws-ou-scp | 1 | a | a | a | a | a | a | B | a | ? | B | a | a |
| welldone-cloud_aws-scps-for-sandbox-and-training-accounts | 1 | a | a | a | a | a | a | a | a | ? | a | a | a |

Statements left out, and why:

- aws-samples_data-perimeter-policy-examples: `service_control_policies/resource_perimeter_scp.json` EnforceResourcePerimeterThirdPartyResources: names a resource that only the adopter can supply
- cloudposse_terraform-aws-service-control-policies: `catalog/region-restriction-templates/DenyRegions.yaml` DenyRegions: a list of Regions to ban; the same collection's list of Regions to allow is used instead
- nicoleepaixao_aws-scp-advanced-library: `docs/apostila.en.md` DenyOutsideApprovedRegions: an excerpt with parts left out ('...'), shown in full elsewhere
- nicoleepaixao_aws-scp-advanced-library: `docs/apostila.md` DenyOutsideApprovedRegions: an excerpt with parts left out ('...'), shown in full elsewhere
