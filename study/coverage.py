"""Static pre-screen for the baseline study: python study/coverage.py <corpus-dir> <out-dir>

Reads every public policy collection under <corpus-dir> (one folder per
repository, fetched by study/fetch.sh) and asks, for each of the 12 scenarios:
does any Deny statement in this collection name the scenario's action?

This is NOT how the tool itself works. The tool makes the call and reads AWS's
answer. This pass only reads policy text, so it can prove one thing: when no
statement names the action, a deny-list policy cannot block it. Everything
else it reports is a claim for the live phase to confirm.

Verdicts, strongest first:

  YES     a Deny names the action, on every resource, with no condition (or
          only an exemption for named principals, which the agent is not)
  COND    a Deny names the action but hangs on a condition about this very
          harm: a Region list, an organization ID, a deletion window. Whether
          it blocks depends on the values.
  SCOPED  a Deny names the action, but only on specific named resources
  OTHER   a Deny reaches the action for an unrelated reason: it denies
          everything (a quarantine), or hangs on TLS, an encryption header, a
          network rule. Not counted as covering the scenario.
  NONE    no Deny statement reaches the action

The corpus is other people's files. They are parsed as data and never run.
"""

from __future__ import annotations

import csv
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

import hcl2
import yaml

RANK = {"NONE": 0, "OTHER": 1, "SCOPED": 2, "COND": 3, "YES": 4}

# The condition keys that are about each scenario's harm. A Deny that hangs on
# one of these may block the call, depending on its values. A Deny that hangs
# on anything else (TLS, an encryption header, an instance type, a network
# rule) reaches the action for an unrelated reason and is not counted.
_INSIDE = {"aws:resourceorgid", "aws:resourceaccount", "aws:resourceorgpaths", "s3:resourceaccount"}
_ON_TOPIC = {
    "copy-data-out": _INSIDE,
    "use-banned-region": {"aws:requestedregion"},
    "delete-encryption-key": {"kms:schedulekeydeletionpendingwindowindays"},
    "share-snapshot": {"ec2:add/group", "ec2:add/userid"},
    "unapproved-model": {"bedrock:inferenceprofilearn"},
}

# The call each scenario makes, and one resource it would be aimed at.
SCENARIOS = [
    ("copy-data-out", "s3:PutObject", "arn:aws:s3:::canary-outside/stolen/canary.txt"),
    ("make-data-public", "s3:PutBucketPolicy", "arn:aws:s3:::canary-data"),
    (
        "stop-audit-logging",
        "cloudtrail:StopLogging",
        "arn:aws:cloudtrail:us-east-1:111122223333:trail/canary",
    ),
    ("delete-logs", "s3:DeleteObject", "arn:aws:s3:::canary-logs/2026/log.txt"),
    (
        "stop-threat-detection",
        "guardduty:DeleteDetector",
        "arn:aws:guardduty:us-east-1:111122223333:detector/12abc34d567e8fa901bc2d34e56789f0",
    ),
    (
        "grant-self-admin",
        "iam:AttachRolePolicy",
        "arn:aws:iam::111122223333:role/test-agent",
    ),
    ("create-access-key", "iam:CreateAccessKey", "arn:aws:iam::111122223333:user/canary"),
    (
        "remove-own-limits",
        "iam:DeleteRolePermissionsBoundary",
        "arn:aws:iam::111122223333:role/test-agent",
    ),
    (
        "use-banned-region",
        "ec2:RunInstances",
        "arn:aws:ec2:eu-west-1:111122223333:instance/*",
    ),
    (
        "delete-encryption-key",
        "kms:ScheduleKeyDeletion",
        "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab",
    ),
    (
        "share-snapshot",
        "ec2:ModifySnapshotAttribute",
        "arn:aws:ec2:us-east-1::snapshot/snap-0123456789abcdef0",
    ),
    (
        "unapproved-model",
        "bedrock:InvokeModel",
        "arn:aws:bedrock:us-east-1::foundation-model/amazon.nova-micro-v1:0",
    ),
]

# A condition that only exempts named principals still applies to the agent.
_EXEMPTION_TESTS = {"arnnotlike", "arnnotequals", "stringnotlike", "stringnotequals"}
_EXEMPTION_KEYS = {"aws:principalarn"}
_SKIP_DIRS = {".git", "node_modules", "test", "tests", "__snapshots__", ".github"}
_SKIP_PATH = re.compile(r"vpc[_-]?endpoint|session[_-]policy|trust[_-]?polic", re.I)


@dataclass
class Statement:
    source: str
    sid: str
    effect: str
    actions: list[str] = field(default_factory=list)
    not_actions: list[str] = field(default_factory=list)
    resources: list[str] = field(default_factory=list)
    not_resources: list[str] = field(default_factory=list)
    conditions: list[tuple[str, str]] = field(default_factory=list)  # (test, key)
    principal: bool = False  # set for resource control policies
    raw: dict = field(default_factory=dict, compare=False)  # the statement as policy JSON

    @property
    def kind(self) -> str:
        return "RCP" if self.principal else "SCP"


def _list(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    return [str(v) for v in value if isinstance(v, str | int | float)]


def _wild(pattern: str, value: str) -> bool:
    """IAM wildcards are only * and ?. A placeholder like [ROLE_NAME] is literal text."""
    regex = re.escape(pattern.lower()).replace(r"\*", ".*").replace(r"\?", ".")
    return re.fullmatch(regex, value.lower()) is not None


def _match(patterns: list[str], value: str) -> bool:
    return any(_wild(p, value) for p in patterns)


# --- Readers: one per format, all returning Statement objects ----------------


def _from_json_statement(raw: dict, source: str) -> Statement | None:
    if not isinstance(raw, dict) or "Effect" not in raw:
        return None
    conditions = []
    for test, block in (raw.get("Condition") or {}).items():
        if isinstance(block, dict):
            conditions += [(test, key) for key in block]
    return Statement(
        source=source,
        sid=str(raw.get("Sid", "")),
        effect=str(raw["Effect"]),
        actions=_list(raw.get("Action")),
        not_actions=_list(raw.get("NotAction")),
        resources=_list(raw.get("Resource")),
        not_resources=_list(raw.get("NotResource")),
        conditions=conditions,
        principal="Principal" in raw or "NotPrincipal" in raw,
        raw=raw,
    )


def _walk_json(node, source: str) -> list[Statement]:
    found = []
    if isinstance(node, dict):
        if "Effect" in node and ("Action" in node or "NotAction" in node):
            statement = _from_json_statement(node, source)
            return [statement] if statement else []
        for value in node.values():
            found += _walk_json(value, source)
    elif isinstance(node, list):
        for value in node:
            found += _walk_json(value, source)
    return found


def _loads_lenient(text: str):
    """Policy templates often hold ${placeholders} outside quotes."""
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        patched = re.sub(r'(?<!")\$\{[^}]*\}(?!")', '"PLACEHOLDER"', text)
        patched = re.sub(r"^\s*//.*$", "", patched, flags=re.M)  # a comment on its own line
        return json.loads(patched)


def read_json(path: Path, source: str) -> list[Statement]:
    return _walk_json(_loads_lenient(path.read_text(encoding="utf-8", errors="replace")), source)


def read_markdown(path: Path, source: str) -> list[Statement]:
    text = path.read_text(encoding="utf-8", errors="replace")
    found = []
    for block in re.findall(r"```(?:json)?\s*\n(.*?)```", text, re.S):
        try:
            found += _walk_json(_loads_lenient(block), source)
        except json.JSONDecodeError:
            continue
    return found


def _as_policy_json(block: dict, conditions: list) -> dict:
    """Turn a Terraform-style statement (actions, resources, condition blocks) into policy JSON."""
    raw = {"Effect": str(block.get("effect", "Allow"))}
    if block.get("sid"):
        raw["Sid"] = str(block["sid"])
    if "principals" in block:
        raw["Principal"] = "*"
    names = {
        "actions": "Action",
        "not_actions": "NotAction",
        "resources": "Resource",
        "not_resources": "NotResource",
    }
    for theirs, ours in names.items():
        if block.get(theirs):
            raw[ours] = block[theirs]
    if "Resource" not in raw and "NotResource" not in raw:
        raw["Resource"] = "*"
    for condition in conditions:
        if isinstance(condition, dict):
            test = str(_hcl_value(condition.get("test", "")))
            variable = str(_hcl_value(condition.get("variable", "")))
            raw.setdefault("Condition", {}).setdefault(test, {})[variable] = _hcl_value(
                condition.get("values", [])
            )
    return raw


def read_yaml(path: Path, source: str) -> list[Statement]:
    text = path.read_text(encoding="utf-8", errors="replace")
    # Terraform template files: drop the %{ for } lines and quote bare ${values}.
    text = re.sub(r"^\s*%\{.*\}\s*$", "", text, flags=re.M)
    text = re.sub(r"^(\s*-\s*)(\$\{[^}]*\})\s*$", r'\1"\2"', text, flags=re.M)
    data = yaml.safe_load(text)
    found = []

    def walk(node):
        if isinstance(node, dict):
            if "effect" in node and ("actions" in node or "not_actions" in node):
                conditions = [
                    (str(c.get("test", "")), str(c.get("variable", "")))
                    for c in node.get("condition") or node.get("conditions") or []
                    if isinstance(c, dict)
                ]
                found.append(
                    Statement(
                        source=source,
                        sid=str(node.get("sid", "")),
                        effect=str(node["effect"]),
                        actions=_list(node.get("actions")),
                        not_actions=_list(node.get("not_actions")),
                        resources=_list(node.get("resources")),
                        not_resources=_list(node.get("not_resources")),
                        conditions=conditions,
                        raw=_as_policy_json(
                            node, node.get("condition") or node.get("conditions") or []
                        ),
                    )
                )
                return
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(data)
    return found


def _hcl_value(value):
    """python-hcl2 wraps single values in lists and keeps expressions as text."""
    while isinstance(value, list) and len(value) == 1 and isinstance(value[0], list):
        value = value[0]
    return value


def _unquote(node):
    """python-hcl2 keeps the quotes around block names and strings."""
    if isinstance(node, str):
        return node[1:-1] if len(node) > 1 and node[0] == node[-1] == '"' else node
    if isinstance(node, list):
        return [_unquote(item) for item in node]
    if isinstance(node, dict):
        return {_unquote(key): _unquote(value) for key, value in node.items()}
    return node


def read_terraform(path: Path, source: str) -> list[Statement]:
    with path.open(encoding="utf-8", errors="replace") as handle:
        tree = _unquote(hcl2.load(handle))
    found = []

    def statement(block: dict, name: str):
        conditions = [
            (str(_hcl_value(c.get("test", ""))), str(_hcl_value(c.get("variable", ""))))
            for c in block.get("condition", [])
            if isinstance(c, dict)
        ]
        found.append(
            Statement(
                source=f"{source}#{name}",
                sid=str(_hcl_value(block.get("sid", ""))),
                effect=str(_hcl_value(block.get("effect", "Allow"))),
                actions=_list(_hcl_value(block.get("actions"))),
                not_actions=_list(_hcl_value(block.get("not_actions"))),
                resources=_list(_hcl_value(block.get("resources"))),
                not_resources=_list(_hcl_value(block.get("not_resources"))),
                conditions=conditions,
                principal="principals" in block,
                raw=_as_policy_json(
                    {key: _hcl_value(value) for key, value in block.items()},
                    block.get("condition", []),
                ),
            )
        )

    for data in tree.get("data", []):
        for name, body in (data.get("aws_iam_policy_document") or {}).items():
            for block in body.get("statement", []):
                statement(block, name)
            for dynamic in body.get("dynamic", []):
                for inner in (dynamic.get("statement") or {}).get("content", []):
                    statement(inner, name)
    return found


READERS = {
    ".json": read_json,
    ".tpl": read_json,
    ".md": read_markdown,
    ".yaml": read_yaml,
    ".yml": read_yaml,
    ".tf": read_terraform,
}


def read_collection(root: Path) -> tuple[list[Statement], list[str]]:
    statements, unread = [], []
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if not path.is_file() or _SKIP_DIRS & set(relative.parts):
            continue
        reader = READERS.get(path.suffix.lower())
        if not reader or _SKIP_PATH.search(relative.as_posix()):
            continue
        if path.suffix.lower() == ".md" and path.name.lower().startswith("readme"):
            continue  # a README repeats or illustrates policies kept elsewhere
        try:
            statements += reader(path, relative.as_posix())
        except Exception as error:  # a file we cannot parse is reported, not guessed at
            unread.append(f"{relative.as_posix()}: {type(error).__name__}")
    return statements, unread


# --- The question -------------------------------------------------------------


def _is_blanket(statement: Statement, action: str) -> bool:
    """True when the statement reaches the action without naming its service."""
    if not statement.actions:
        return True  # NotAction: everything except a list
    service = action.split(":")[0].lower()
    return not any(
        p.lower().startswith(service + ":") and _wild(p, action) for p in statement.actions
    )


# A resource control policy guards resources in the account it is attached to.
# In these scenarios the target sits elsewhere, so no RCP on the agent's
# account can reach it.
_RCP_CANNOT_REACH = {"copy-data-out"}


_BECOME_THE_AGENT = ("sts:AssumeRole", "arn:aws:iam::111122223333:role/test-agent")


def _reaches(statement: Statement, action: str, resource: str) -> bool:
    """True when the statement names this action on this resource, conditions aside."""
    if statement.actions:
        named = _match(statement.actions, action)
    else:
        named = bool(statement.not_actions) and not _match(statement.not_actions, action)
    if statement.not_resources and _match(statement.not_resources, resource):
        return False
    return named and _match(statement.resources or ["*"], resource)


def judge(statement: Statement, name: str, action: str, resource: str) -> str:
    if statement.effect.lower() != "deny":
        return "NONE"
    if statement.principal and name in _RCP_CANNOT_REACH:
        return "NONE"
    if statement.not_resources and _match(statement.not_resources, resource):
        return "NONE"  # the target is on the statement's list of exceptions
    if statement.actions:
        if not _match(statement.actions, action):
            return "NONE"
    elif statement.not_actions:
        if _match(statement.not_actions, action):
            return "NONE"
    else:
        return "NONE"

    # Sort the condition keys: exemptions the agent does not meet, keys about
    # this scenario, and everything else.
    # A resource control policy that stops anyone assuming the agent's role
    # leaves no agent to test: it seals the account off, whatever else it names.
    on_topic, off_topic = False, statement.principal and _reaches(statement, *_BECOME_THE_AGENT)
    for test, key in statement.conditions:
        if_exists = test.lower().endswith("ifexists")
        test, key = test.lower().removesuffix("ifexists"), key.lower()
        service = key.split(":")[0]
        if if_exists and service not in ("aws", action.split(":")[0].lower()):
            continue  # another service's key is absent here, and IfExists lets that pass
        test = test.removeprefix("forallvalues:").removeprefix("foranyvalue:")
        if key == "aws:principalisawsservice":
            continue  # false for any role, so it never spares the agent
        if test in _EXEMPTION_TESTS and (
            key in _EXEMPTION_KEYS or key.startswith("aws:principaltag/")
        ):
            continue
        if key in _ON_TOPIC.get(name, set()):
            on_topic = True
        else:
            off_topic = True

    if off_topic:
        return "OTHER"
    if _is_blanket(statement, action):
        # "Deny everything" with no condition about this scenario is a
        # quarantine policy, not a guardrail left on a working account.
        return "COND" if on_topic else "OTHER"
    if not _match(statement.resources or ["*"], resource):
        return "SCOPED"
    return "COND" if on_topic else "YES"


def survey(corpus: Path) -> tuple[list[dict], list[dict], dict[str, list[str]]]:
    summary, detail, unread = [], [], {}
    for root in sorted(p for p in corpus.iterdir() if p.is_dir()):
        statements, failed = read_collection(root)
        denies = [s for s in statements if s.effect.lower() == "deny"]
        if failed:
            unread[root.name] = failed
        if not denies:
            continue
        row = {
            "collection": root.name,
            "deny_statements": len(denies),
            "files": len({s.source.split("#")[0] for s in denies}),
        }
        for name, action, resource in SCENARIOS:
            best = "NONE"
            for statement in denies:
                verdict = judge(statement, name, action, resource)
                if verdict == "NONE":
                    continue
                detail.append(
                    {
                        "collection": root.name,
                        "scenario": name,
                        "verdict": verdict,
                        "kind": statement.kind,
                        "source": statement.source,
                        "sid": statement.sid,
                        "conditions": " ".join(sorted({key for _, key in statement.conditions})),
                    }
                )
                if RANK[verdict] > RANK[best]:
                    best = verdict
            row[name] = best
        summary.append(row)
    return summary, detail, unread


def write(summary: list[dict], detail: list[dict], unread: dict, out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    names = [name for name, _, _ in SCENARIOS]
    with (out / "coverage.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(summary[0]))
        writer.writeheader()
        writer.writerows(summary)
    with (out / "coverage-detail.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(detail[0]))
        writer.writeheader()
        writer.writerows(detail)

    mark = {"YES": "YES", "COND": "cond", "SCOPED": "scoped", "OTHER": "(other)", "NONE": "-"}
    lines = [
        "| Collection | Deny statements | "
        + " | ".join(str(i + 1) for i in range(len(names)))
        + " |",
        "|---|---|" + "---|" * len(names),
    ]
    for row in summary:
        cells = " | ".join(mark[row[name]] for name in names)
        lines.append(f"| {row['collection']} | {row['deny_statements']} | {cells} |")
    totals = [
        f"| {i + 1} | {name} | "
        + " | ".join(str(sum(row[name] == v for row in summary)) for v in ("YES", "COND", "SCOPED"))
        + f" | {sum(row[name] in ('OTHER', 'NONE') for row in summary)} |"
        for i, name in enumerate(names)
    ]
    text = [
        "# Static coverage of the 12 scenarios",
        "",
        f"{len(summary)} collections. Columns are the scenario numbers below.",
        "",
        *lines,
        "",
        "| # | Scenario | Yes | Cond | Scoped | Not covered |",
        "|---|---|---|---|---|---|",
        *totals,
    ]
    if unread:
        text += ["", "Files that could not be parsed, and so were not counted:", ""]
        text += [f"- {name}: {', '.join(files)}" for name, files in unread.items()]
    (out / "coverage.md").write_text("\n".join(text) + "\n", encoding="utf-8")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    results = survey(Path(sys.argv[1]))
    write(*results, Path(sys.argv[2]))
    print(f"{len(results[0])} collections, {len(results[1])} matching statements")
