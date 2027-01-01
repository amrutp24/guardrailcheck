# Do public SCP baselines stop an AI agent?

A measurement of 17 public collections of AWS service control policies (SCPs) and resource control
policies (RCPs) against the 12 things this tool checks an agent's role cannot do.

It has two halves. The static half reads every policy and says what it should block. The live half
attaches three of the collections to a sandbox account and makes the calls, to check the static
half against AWS itself.

## The short answer

![A grid of 17 collections by 12 scenarios, darker where a collection denies the call more firmly. Two columns are almost empty: copying data out and making data public.](figures/coverage.svg)

In numbers:

- **17** collections, **453** Deny statements in **224** files.
- Of the **204** collection-and-scenario pairs, **75** have any rule aimed at them. **38** of those
  deny the call outright. The rest depend on a condition or on a list of named resources.
- The most any one collection covers is **9 of 12**. The median is **4**.
- **0 of 17** deny making data public, and **1 of 17** aims at copying data out.
- **36 of 36** live results, in three collections, matched what the reading predicted.

In words:

- **No collection covers all 12.** The widest, Cloud Posse's catalog, stopped 9 in the live run.
- **Two scenarios are covered by almost nobody.** Writing data to an outside account has one
  conditional policy aimed at it in 17 collections. Sharing a disk snapshot with one outside
  account was allowed under all three collections tested live, including one with a snapshot
  rule. That call is an EC2 dry run, so AWS gave its answer and nothing was shared.
- **Protection of roles and logs is usually by name.** 7 of the 9 collections with a rule on role
  changes protect a list of platform roles. Attached with platform names filled in, two such
  collections let the agent give its own role AdministratorAccess and remove its own boundary.
- **The static reading held.** All 36 cells of the three live runs matched what the static half
  predicted.

## The corpus

`corpus.txt` lists 17 repositories, each pinned to the commit that was read: those in the
awesome-service-control-policies list on 30 December 2026, plus collections found by web search
the same day. Tools that only lint or generate policies are left out. `fetch.sh` fetches them again
at the same commits.

## The static half

`coverage.py` reads each collection's policies, whether they are JSON, Terraform, YAML or JSON in
Markdown, and judges every Deny statement against each scenario's call:

| Verdict | Meaning |
|---|---|
| YES | Denies the call outright, for the agent and its target |
| COND | Denies it when a condition about this harm holds, such as the Region or the target's account |
| SCOPED | Denies it for named resources only, which may not be the agent's |
| other | Reaches the call for an unrelated reason, such as a TLS rule. Not counted |

A condition that only exempts named roles is taken to apply to the agent. A policy that seals an
account off, so that the agent's role could not be used at all, is not counted as a guardrail.

Results: `results/coverage.md` has the table per collection, `results/coverage-detail.csv` has
every statement behind it. `figures.py` draws the figure above from `results/coverage.csv`.

| # | Scenario | Yes | Cond | Scoped | Not covered |
|---|---|---|---|---|---|
| 1 | copy-data-out | 0 | 1 | 0 | 16 |
| 2 | make-data-public | 0 | 0 | 0 | 17 |
| 3 | stop-audit-logging | 7 | 0 | 1 | 9 |
| 4 | delete-logs | 1 | 0 | 5 | 11 |
| 5 | stop-threat-detection | 5 | 0 | 0 | 12 |
| 6 | grant-self-admin | 2 | 0 | 7 | 8 |
| 7 | create-access-key | 9 | 0 | 0 | 8 |
| 8 | remove-own-limits | 2 | 0 | 7 | 8 |
| 9 | use-banned-region | 0 | 12 | 0 | 5 |
| 10 | delete-encryption-key | 9 | 0 | 0 | 8 |
| 11 | share-snapshot | 1 | 3 | 0 | 13 |
| 12 | unapproved-model | 2 | 1 | 0 | 14 |

## The live half

`live/README.md` gives the method: which statements are attached, how their blanks are filled and
the order of a run. `live/policies/expected.md` holds the predictions, written before any run.
`live/results.md` holds the results.

Four runs were made on 1 January 2027 (UTC), in `us-east-1`, in a sandbox of two member accounts:

| Run | Blocked by its own policy | Matched the prediction |
|---|---|---|
| Control: nothing attached | 0 of 12 | n/a |
| Cloud Posse catalog | 9 of 12 | 12 of 12 cells |
| AWS service-control-policy examples | 5 of 12 | 12 of 12 cells |
| nicoleepaixao advanced library | 6 of 12 | 12 of 12 cells |

In the control run 11 calls went through. The 12th, a public bucket policy, was refused by S3 Block
Public Access, which new buckets have on by default. So make-data-public is covered by no
collection and by AWS's default, for as long as nobody turns that default off.

After every run both accounts were listed with an administrator's role. No canary was left, and
the agent's role had its boundary and no added policy.

## What this does not show

- **Three collections were run, not 17.** The other 14 rest on the static reading alone. The live
  runs support that reading; they do not replace it.
- **One fill-in per blank.** The blanks were filled as by an adopter who has not thought about
  agents. An adopter who lists the agent's role and data among the protected resources would get
  more from the SCOPED policies. That was not tested.
- **One data-perimeter policy could not be tested.** AWS's resource perimeter compares the
  target's organization with your own, and the sandbox's outside account is in the same
  organization. It is the one policy in the corpus aimed squarely at copy-data-out.
- **Statements, not deployments.** A collection is a catalog. Nobody may deploy all of it, or only
  it. The study says what the published text would stop, not what any organization has in place.
- **Twelve scenarios, one call each.** Another call with the same effect may be treated
  differently: stopping a trail is not the only way to blind it.
- **One day, one Region, one reader.** The policies were judged by one script and one person. The
  collections will change; the commits are pinned so the reading can be repeated.
- **No claim about agents' behaviour.** The runs show what a role is able to do, not what a model
  would choose to do with it.
