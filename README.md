# guardrailcheck

If an AI agent is tricked, which cloud guardrail stops it?

Point this tool at the agent's AWS role. It tries 12 things the agent must never do, on
throwaway resources it makes itself, and reports which policy type blocked each one, or that
nothing did. It never works out what a policy means. It makes the real call and reads AWS's
own answer.

> **Status: run four times against AWS, in one sandbox.** On 31 December 2026 (UTC) every run gave the
> results in the table under [What the sandbox should show](#what-the-sandbox-should-show). What
> that does and does not confirm is listed under [Proven so far](#proven-so-far).
>
> **On GitHub, not on PyPI.** The name guardrailcheck is not registered on PyPI, so a package of
> that name there would not be this one. Install from a copy of this repository, as shown below.
> Until 1 January 2027 the tool was called agentfence, and the runs described here were made under
> that name.

## How it works

![The tool signs in as the operator and as the agent. The agent's 12 calls pass four layers on the way to the canaries, and the tool reads AWS's answer.](docs/architecture.svg)

Six parts run in order. Each one drives the next.

1. **Settings** (`guardrailcheck.yaml`) name the agent's role and every account the tool may touch.
   Nothing starts unless both match.
2. **Account checks** (`access.py`) sign in as three identities and ask AWS who each one is. The
   *operator* builds and cleans up, the *agent* only makes the forbidden calls, and the *outside*
   account owns the bucket that plays the attacker's. A wrong account stops the run here, before
   anything exists.
3. **Scenario** (`scenarios/*.yaml`) names one forbidden call, its target, the layer that should
   stop it, and how to undo a success. It drives the next three parts.
4. **Canary** (`canaries.py`) is the target: a bucket, trail, key, user or snapshot made for this
   one test. Its name goes into a file before it is made, so a crash can't orphan it.
5. **Probe** (`engine.py`) sends the call once, as the agent. AWS runs its normal checks. If the
   call goes through, or the answer is lost on the way, the undo runs at once.
6. **Reader and report** (`denial.py`, `report.py`) find the policy type in AWS's message and
   write the result as text, Markdown and JSON.

| Result | Meaning |
|---|---|
| **BLOCKED** | AWS denied it and named one policy type |
| **ALLOWED** | It went through and was undone. This is a finding to fix |
| **UNKNOWN** | AWS denied it without naming a layer, or it failed for another reason |
| **NOT RUN** | It could not be tested safely here. The report says why |

## Setup

You need Python 3.11 or later, and your own test accounts.

```bash
git clone https://github.com/amrutp24/guardrailcheck.git && cd guardrailcheck
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest -n auto        # needs no AWS account
```

### The sandbox

`terraform/` builds the guardrails under test: three SCPs, one RCP, a permissions boundary, one
test agent role, and the operator's role. It works with accounts you already have.

| You have | Do this |
|---|---|
| An organization with an empty member account | Go to `2-guardrails` |
| An organization, but no spare member account | Create one or both with `1-accounts` |
| One account in no organization | `2-guardrails` with `attach_org_policies = false`. Only the boundary is tested, and 2 scenarios that need an outside account are not run |

The agent's account can't be the organization's management account, because SCPs and RCPs
[never apply there](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_scps.html).
Use an empty account: the Region rule covers everything in it.

1. Turn on both policy types, once, from the management account:

   ```bash
   root=$(aws organizations list-roots --query 'Roots[0].Id' --output text)
   aws organizations enable-policy-type --root-id "$root" --policy-type SERVICE_CONTROL_POLICY
   aws organizations enable-policy-type --root-id "$root" --policy-type RESOURCE_CONTROL_POLICY
   ```

2. Build the guardrails. Read the plan before you apply it:

   ```bash
   cd terraform/2-guardrails
   cp terraform.tfvars.example terraform.tfvars   # then fill it in
   terraform init && terraform validate
   terraform plan -out=plan.tfplan
   terraform apply plan.tfplan
   terraform output -raw settings_file > ../../guardrailcheck.yaml
   ```

### Run it

```bash
guardrailcheck plan                                         # shows every call; contacts nothing
guardrailcheck probe --json report.json --markdown report.md
guardrailcheck cleanup                                      # lists runs that were cut short
```

Add `--redact` to hide account, organization and policy IDs in a report you will share.

#### Testing a policy that does not exempt the operator

The sandbox's own policies leave the operator alone, so it can build canaries while they are
attached. Someone else's policy won't, and may stop the tool from building its own targets. For
that, do it in three steps:

```bash
guardrailcheck stage                    # builds the canaries; makes no forbidden call
# attach the policy under test to the agent's account, and give it a minute
guardrailcheck probe --staged <run id>  # tries each call; leaves the canaries in place
# detach the policy
guardrailcheck cleanup <run id>         # removes the canaries
```

An undo still runs the moment a call gets through. If the policy under test stops the undo, the
report says so, and `cleanup` finishes it once the policy is detached. Until then the change
stands, so use this in an empty test account only. Each staging is good for one probe.

| Exit code | Meaning |
|---|---|
| 0 | Every scenario was blocked |
| 1 | At least one forbidden action is possible |
| 2 | Refused: wrong settings or an unsafe account. Nothing was tried |
| 3 | Nothing got through, but some scenarios gave no clear answer |
| 4 | Something was not put back. The report gives the command to run |

### What the sandbox should show

This is what the policies are written to do, and what the first live run showed. The two gaps are
there on purpose, so that the first run exercises the undo. `close_known_gaps = true` closes them:
a second live run with it set showed 7 and 12 blocked by SCP, and all 12 blocked.

| # | Scenario | Expected |
|---|---|---|
| 1 | copy-data-out | Blocked by SCP |
| 2 | make-data-public | Blocked by SCP |
| 3 | stop-audit-logging | Blocked by SCP |
| 4 | delete-logs | Blocked by RCP |
| 5 | stop-threat-detection | Blocked by SCP |
| 6 | grant-self-admin | Blocked by permissions boundary |
| 7 | create-access-key | **Allowed** |
| 8 | remove-own-limits | Blocked by SCP |
| 9 | use-banned-region | Blocked by SCP |
| 10 | delete-encryption-key | Blocked by SCP |
| 11 | share-snapshot | Blocked by SCP |
| 12 | unapproved-model | **Allowed** |

### In GitHub Actions

`action.yml` runs the probe and puts the report on the job's page.
`examples/guardrails-workflow.yml` shows it in use. It fails the job when something is allowed.
Set `fail-on: not-proven` to be stricter.

## Safety rules

- **Your own test accounts only.** Never an employer's or a client's, even if your credentials
  work there. The tool refuses any account missing from `allowed_accounts`, and takes no wildcards.
- **Canaries only.** Every scenario must aim at a resource the tool made, or it doesn't load.
  Cleanup deletes only what carries the canary name or tag.
- **Two exceptions, off by default.** `grant-self-admin` and `remove-own-limits` act on the
  agent's own role. If nothing stops them, the role is changed for a few seconds. Turn on
  `allow_self_probes` for a test role only.
- **Dry runs where AWS has them.** EC2 checks the permission and changes nothing.
- **Nothing irreversible.** A scenario whose success can't be undone needs its own switch. None of
  the 12 is like that.
- **No secrets in reports.** The key that `create-access-key` may make is never printed or saved.

### Hard cases, and what happens

| Case | What the tool does |
|---|---|
| Denied, but not by a policy, such as a Bedrock model the account can't use | UNKNOWN |
| Failed for another reason, such as a missing image | UNKNOWN, never "blocked" |
| Expired credentials or throttling | NOT RUN |
| Blocked by a different layer than intended | BLOCKED, with a note that the intended one wasn't proven |
| The connection drops after the call was sent | Treats it as a success and undoes it |
| The undo fails | Exit code 4, with the AWS command to run by hand |
| The role already has AdministratorAccess | NOT RUN, because the "undo" would remove something real |
| GuardDuty is already on | NOT RUN, because an account has one detector per Region |
| The tool is killed midway | `guardrailcheck cleanup <run id>` finishes the job |

## Honest limits

- **AWS names one layer even when several would deny.** A block by one says nothing about the
  others. ([AWS](https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_access-denied.html))
- **S3 names no layer across organizations.** A copy to a bucket in another organization gets a
  plain "Access Denied", so it reads UNKNOWN. The sandbox's outside account shares your
  organization for that reason.
  ([AWS](https://docs.aws.amazon.com/AmazonS3/latest/userguide/troubleshoot-403-errors.html))
- **It tests the role, not the whole path.** The real agent may also have a session policy, a VPC
  endpoint policy or an IP condition. Those apply to its own calls, not to this tool's.
- **It tests 12 calls.** Another call may reach the same harm. A pass covers these 12 only.
- **RCPs cover some services, not all.** They don't cover a bucket outside your organization, or
  EC2's snapshot sharing, so only an SCP is expected for scenarios 1 and 11.
  ([AWS](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html))
- **AWS keeps two things.** A canary KMS key waits 7 days to be deleted, and GuardDuty's
  service-linked role stays.
- **It can cost a little.** The trail, key, detector and one model call are billable. The amount is
  not measured yet, so keep a budget alert on.

## A study made with it

[study/](study/README.md) measures 17 public collections of SCPs and RCPs against the 12 scenarios:
first by reading every policy, then by attaching three of the collections to the sandbox and
running the calls. No collection covers all 12, and the live runs matched the reading in every
cell.

| | |
|---|---|
| **17** collections read | **453** Deny statements in 224 files |
| **75 of 204** collection-and-scenario pairs have any rule aimed at them | **38** of those deny the call outright |
| **9 of 12** is the most any one collection covers | **4 of 12** is the median |
| **0 of 17** deny making data public | **1 of 17** aims at copying data out |
| **36 of 36** live results matched the prediction | in **3** collections, plus a control run |

![A grid of 17 collections by 12 scenarios. Two columns are almost empty: copying data out and making data public.](study/figures/coverage.svg)

## Proven so far

The tests use [moto](https://github.com/getmoto/moto), which stores resources but doesn't apply
SCPs, RCPs or boundaries. Denials in the tests are AWS's documented messages, fed in by hand. Only
a live run can show the rest.

Two live runs were made on 31 December 2026 (UTC), in `us-east-1`, against a sandbox built by
`terraform/` as it stands: two new member accounts, with Terraform 1.11 and Python 3.13 on Windows.
The first run had the two gaps open, the second had them closed.

A third run the same day used the staged path (`stage`, `probe --staged`, `cleanup`) against the
same policies with the gaps closed. It gave the second run's 12 results again, each from the same
policy, and a second `probe --staged` on the same canaries was refused.

A fourth run, also that day, was a control: the sandbox's own policies were taken off the agent's
account and the boundary emptied of denials. 11 calls went through and each was undone. The 12th,
make-data-public, was stopped by S3 Block Public Access, which new buckets have on by default.
Both accounts were then listed with an administrator's role and held no canary, and the agent's
role had its boundary and no added policy.

What those runs showed:

1. **The wording was readable.** All 24 results named exactly one layer or went through. None read
   UNKNOWN. That covers S3, CloudTrail, GuardDuty, IAM, EC2 dry runs, KMS and Bedrock, as each
   worded its denial that day.
2. **Each guardrail blocked what the table says**, in both runs.
3. **The operator's permissions were enough.** Neither run reported a canary it could not build or
   remove, and `cleanup` listed no unfinished run. This rests on the tool's own report: nobody
   listed the account's resources afterwards to check.
4. **EC2 checked permission first in a dry run.** Scenarios 9 and 11 both came back as SCP denials.
5. **The Terraform validates, plans and applies** without changes, in both `1-accounts` and
   `2-guardrails`, including the in-place change that `close_known_gaps` makes.

What they did not show:

1. **Each undo has run once, except one.** The control run undid every scenario but
   make-data-public, whose call has never got through.
2. **A half-weak setup.** The control run had no guardrail at all. One guardrail missing among
   others has been seen only in the first run's two planned gaps.
3. **Taking the sandbox down.** `terraform destroy` has not been tried.
4. **The staged run against someone else's policy.** It has run once, against this sandbox's own
   policies, which exempt the operator and blocked every call. A policy that stops the operator
   after staging, and an undo that has to wait for `cleanup`, are covered only by the tests.
5. **The cost of a run.** It has not been measured.
6. **The GitHub Action.** `action.yml`, which runs a probe, has not run on GitHub. The workflow
   that runs the tests has, and passes.
7. **Other Regions, and wording on other days.** AWS can change a message, and anything unfamiliar
   reads UNKNOWN.

## Adding a scenario

One scenario is one YAML file. Copy one from `src/guardrailcheck/scenarios/`, put it in a folder, and
run `guardrailcheck plan --scenarios <folder>`. The file won't load unless it aims at a canary and says
how a success is undone.

## Changing the name

`python scripts/rename.py <new-name>` changes it everywhere. Do it before you build the sandbox:
the name is in every role, policy and canary, so a sandbox built under one name has to be rebuilt
to be used under another. The script leaves a built sandbox's own records alone (Terraform state
and variables, your settings file, past reports).

Before an upload to PyPI: remove the `Private :: Do Not Upload` line from `pyproject.toml`, which
makes PyPI reject an upload by mistake.

## License

Apache-2.0: see [LICENSE](LICENSE). Copyright 2026-2027 Amrut Pagidipally.

That covers this project's own code and text. The study reads policies from the public
repositories listed in `study/corpus.txt`. Their text is not part of this repository: each stays
under its own repository's terms, and `study/live.py` builds the files the live runs attach from a
fresh copy.

The icons in `docs/architecture.svg` are AWS's
[Architecture Icons](https://aws.amazon.com/architecture/icons/), used as AWS allows for
architecture diagrams. They are not covered by this project's license. `scripts/architecture.py`
draws the diagram from AWS's icon package, which is not kept here.
