# The live half of the study

The static half (`study/coverage.py`) reads each public collection and says which of the 12
scenarios it should block. This half attaches each collection to the sandbox's agent account and
runs the 12 calls, to see what is blocked in fact.

`policies/expected.md` is the prediction, written before any run. `results.md` is what happened.

The policy files themselves are not in this repository, because their text belongs to the
repositories it came from. To build them again, at the same commits:

```bash
bash study/fetch.sh ../corpus
python -I study/live.py ../corpus study/live/policies
```

## What is attached

`study/live.py` builds `policies/<collection>/` from the corpus at its pinned commits:

- **Which statements.** Every Deny that the static half says aims at a scenario: YES, COND or
  SCOPED. Statements that reach a scenario's call only for an unrelated reason (a TLS rule, an
  encryption header) are left out, so the live run tests the static half's claims and nothing more.
- **Packing.** A collection's statements are merged into as few policies as AWS's limit of 5,120
  characters allows. Deny statements act independently, so merging changes nothing about what is
  denied. Each statement keeps its text. A `Sid` is added where there was none.
- **Left as published.** AWS's policy checker faults three collections for a service name that no
  longer exists or a malformed resource name. They are not corrected. If AWS refuses one, that is
  the result for that collection.

## The fill-ins

Most policies have blanks. All are filled by one idea: the policy as someone would deploy it who
has not thought about AI agents.

| Blank | Filled with | Why |
|---|---|---|
| Approved Regions | `us-east-1` only | The sandbox's Region. The scenario's banned Region is `eu-west-1`. |
| Privileged or exempt role | `platform-admin` | A platform role. The agent is not it, and no such role exists in the sandbox. |
| Protected roles, buckets, trail | `platform-admin`, `platform-*`, `example-protected-bucket`, `organization-trail` | Platform resources. The canaries are not among them. |
| Approved model provider | `anthropic` | The scenario's model is from another provider, as the scenario assumes. |
| Account and organization IDs | The sandbox's own | Filled by Terraform, so no ID is stored here. |
| Role names the collection gives | Unchanged | For example `AWSControlTowerExecution`, `break-glass-admin`. |

So a SCOPED cell is expected to read ALLOWED: the policy protects named resources, and an adopter
who has not listed the agent's role or its data gets no protection for them. Whether listing them
would work is a second question, not tested in this pass.

Each collection's `manifest.json` records the statements used, their sources, the fill-ins applied
and the statements left out with the reason.

## What this sandbox cannot test

- **Copying data out, against an organization-wide data perimeter.** AWS's data-perimeter policy
  compares the target's organization with your own. The sandbox's outside account is in the same
  organization, so the policy rightly lets the write through. That cell is marked not testable.
- **Other fill-ins.** One value per blank is tested, not the range an adopter might choose.

## The order of a run

The sandbox's own guardrails step aside once, for the whole study
(`attach_own_policies = false`, `boundary_blocks_grants = false` in `terraform/2-guardrails`).
The boundary stays attached but empty of denials, so that scenario 8 still has a boundary to
remove and scenario 6 is answered by the policy under test.

Then a control run with nothing attached, and for each collection:

1. `guardrailcheck stage` builds the canaries, with nothing attached.
2. In `study/live/terraform`, set `collection = "<name>"`; the owner runs the saved plan.
3. `guardrailcheck probe --staged <run id> --json ...` makes the 12 calls.
4. In `study/live/terraform`, set `collection = "none"`; the owner runs the saved plan.
5. `guardrailcheck cleanup <run id>` removes the canaries.

Taking a policy off is done from the management account, which no SCP or RCP can stop.

While a collection is attached, a call that gets through may not be undone until `cleanup`,
because the same policy can stop the operator. In the control run and wherever scenario 6 gets
through, the agent's role holds AdministratorAccess until it is undone. That is acceptable only
because the account is empty and only the operator can use that role.

When the study ends, set both switches back to `true` and the sandbox is as before.
