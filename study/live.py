"""Turn each collection into policies that can be attached for the live run.

    python -I study/live.py <corpus folder> study/live/policies

Takes the Deny statements that the static study says aim at one of the 12
scenarios (YES, COND or SCOPED), fills their blanks by the rules below, and
packs them into as few policies as AWS's size limit allows. Nothing here calls
AWS.

The fill-ins follow one idea: the policy as an adopter would deploy it who has
not thought about AI agents. So the approved Region is the sandbox's, the
privileged roles are platform roles that the agent is not, and the protected
resources are platform resources that the canaries are not.

Account IDs are left as the tokens ${agent_account_id}, ${management_account_id}
and ${organization_id}, which the Terraform fills in, so the files hold no ID.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import coverage as study

MAX_CHARS = 5120  # AWS's limit for one SCP or RCP, without whitespace
MAX_POLICIES = 4  # five per account, less the FullAWSAccess one already there
APPROVED_REGION = "us-east-1"
PRIVILEGED_ROLE = "platform-admin"

# Blank -> what goes in. Applied as text, in this order.
TEXT_FILLS = [
    ("${Account}", "${agent_account_id}"),
    ("${management_account_id}", "${management_account_id}"),
    ("<my-org-id>", "${organization_id}"),
    ("${Region}", APPROVED_REGION),
    ("[PRIVILEGED_ROLE]", PRIVILEGED_ROLE),
    ("NAME_OF_YOUR_CLOUD_ENGINEERING_ROLE", PRIVILEGED_ROLE),
    ("[PROTECTED_ROLE_PREFIX]", "platform-"),
    ("[PROTECTED_ROLE_NAME]", PRIVILEGED_ROLE),
    ("[BUCKET_TO_PROTECT]", "example-protected-bucket"),
    ("[CLOUDTRAIL_NAME]", "organization-trail"),
    ("${namespace}", "myisb"),
    # The approved model provider: any one that the scenario's model is not from.
    ("foundation-model/<unique-identifier>.", "foundation-model/anthropic."),
]

# A whole value that is one blank -> the list that replaces it.
VALUE_FILLS = {
    "${var.protect_iam_role_resources}": [f"arn:aws:iam::*:role/{PRIVILEGED_ROLE}"],
    "${var.protect_s3_bucket_resources}": [
        "arn:aws:s3:::example-protected-bucket",
        "arn:aws:s3:::example-protected-bucket/*",
    ],
}

# List entries that are optional extras: dropped, not filled.
DROPPED_ENTRIES = {"${additionalPrincipalExceptions}"}

_TOKENS = ("${agent_account_id}", "${management_account_id}", "${organization_id}")
_BLANK = re.compile(r"\$\{[^}]*\}|\[[A-Z][A-Z_ ]{2,}\]|<[^>\"]{2,40}>|\{example[^}]*\}|PLACEHOLDER")

# Cells the sandbox cannot test fairly, whatever the run shows.
UNTESTABLE = {
    ("aws-samples_data-perimeter-policy-examples", "copy-data-out"): (
        "The policy compares the target's organization with your own. The sandbox's "
        "outside account is in the same organization, so the policy rightly lets the "
        "write through. It needs a bucket in an account outside the organization."
    ),
}


_OPEN = "depends on the values"
_EXPECT = {"YES": "BLOCKED", "COND": _OPEN, "SCOPED": "ALLOWED"}


class Skip(Exception):
    """This statement is left out, for the reason given."""


def _fill(node, in_exception_list: bool = False):
    if isinstance(node, str):
        for blank, value in TEXT_FILLS:
            node = node.replace(blank, value)
        return node
    if isinstance(node, list):
        return [_fill(item) for item in node if item not in DROPPED_ENTRIES]
    if isinstance(node, dict):
        return {key: _fill(value) for key, value in node.items()}
    return node


def _has_blank(node) -> str | None:
    text = json.dumps(node)
    for token in _TOKENS:
        text = text.replace(token, "")
    found = _BLANK.search(text)
    return found.group(0) if found else None


def prepare(raw: dict, notes: list[str]) -> dict:
    """Fill one statement's blanks, or raise Skip."""
    text = json.dumps(raw, default=str)
    if '"..."' in text:
        raise Skip("an excerpt with parts left out ('...'), shown in full elsewhere")
    statement = json.loads(text)

    for key in ("Resource", "NotResource"):
        value = statement.get(key)
        if isinstance(value, str) and value in VALUE_FILLS:
            statement[key] = VALUE_FILLS[value]
            notes.append(f"{value} -> platform resources, not the canaries")
        elif isinstance(value, list):
            # Exceptions for AWS-owned resources that need a per-Region name:
            # dropping one only makes the Deny wider, for resources no scenario touches.
            kept = [v for v in value if not re.search(r"<[^>]+>", str(v))]
            if len(kept) != len(value):
                if key == "Resource" or not kept:
                    raise Skip("names a resource that only the adopter can supply")
                notes.append(f"{len(value) - len(kept)} {key} entries with blanks dropped")
                statement[key] = kept

    for test, block in (statement.get("Condition") or {}).items():
        for variable in list(block):
            if variable.lower() != "aws:requestedregion":
                continue
            kind = test.lower().split(":")[-1].removesuffix("ifexists")
            if kind.startswith("stringnotequals") or kind.startswith("stringnotlike"):
                if block[variable] != [APPROVED_REGION]:
                    notes.append(f"approved Regions -> {APPROVED_REGION} only")
                block[variable] = [APPROVED_REGION]
            else:
                raise Skip(
                    "a list of Regions to ban; the same collection's list of Regions to "
                    "allow is used instead"
                )

    filled = _fill(statement)
    if filled != statement:
        notes.append("role, bucket, trail and account blanks -> platform names")
    left = _has_blank(filled)
    if left:
        raise Skip(f"a blank this script has no rule for: {left}")
    return filled


def _size(statements: list[dict]) -> int:
    document = {"Version": "2012-10-17", "Statement": _with_sids(statements)}
    text = json.dumps(document, separators=(",", ":"))
    for token in _TOKENS:
        text = text.replace(token, "0" * 12)
    return len(text)


def pack(statements: list[dict]) -> list[list[dict]]:
    """First-fit, largest first, into policies under the size limit."""
    policies: list[list[dict]] = []
    for statement in sorted(statements, key=lambda s: -_size([s])):
        for policy in policies:
            if _size([*policy, statement]) <= MAX_CHARS:
                policy.append(statement)
                break
        else:
            policies.append([statement])
    return policies


def _with_sids(statements: list[dict]) -> list[dict]:
    """A Sid must be letters and digits, and unique within a policy."""
    seen: dict[str, int] = {}
    out = []
    for statement in statements:
        statement = dict(statement)
        sid = re.sub(r"[^0-9A-Za-z]", "", str(statement.get("Sid", ""))) or "Statement"
        seen[sid] = seen.get(sid, 0) + 1
        statement["Sid"] = sid if seen[sid] == 1 else f"{sid}{seen[sid]}"
        out.append({"Sid": statement.pop("Sid"), **statement})
    return out


def build(corpus: Path, out: Path) -> list[dict]:
    rows = []
    for root in sorted(p for p in corpus.iterdir() if p.is_dir()):
        statements, _ = study.read_collection(root)
        chosen: dict[str, dict] = {}  # filled statement text -> record
        skipped = []
        for statement in statements:
            verdicts = {
                name: study.judge(statement, name, action, resource)
                for name, action, resource in study.SCENARIOS
            }
            aimed = {n: v for n, v in verdicts.items() if study.RANK[v] >= study.RANK["SCOPED"]}
            if not aimed:
                continue
            notes: list[str] = []
            try:
                filled = prepare(statement.raw, notes)
            except Skip as reason:
                skipped.append(
                    {"source": statement.source, "sid": statement.sid, "reason": str(reason)}
                )
                continue
            key = statement.kind + json.dumps(filled, sort_keys=True)
            record = chosen.setdefault(
                key,
                {"kind": statement.kind, "statement": filled, "sources": [], "aimed": {}},
            )
            record["sources"].append(statement.source)
            record["notes"] = sorted(set(record.get("notes", []) + notes))
            for name, verdict in aimed.items():
                if study.RANK[verdict] > study.RANK[record["aimed"].get(name, "NONE")]:
                    record["aimed"][name] = verdict
        if not chosen:
            continue

        folder = out / root.name
        folder.mkdir(parents=True, exist_ok=True)
        for old in folder.glob("*.json"):
            old.unlink()
        files = {}
        for kind in ("SCP", "RCP"):
            mine = [r["statement"] for r in chosen.values() if r["kind"] == kind]
            policies = pack(mine)
            if len(policies) > MAX_POLICIES:
                raise SystemExit(f"{root.name}: {len(policies)} {kind}s: too many for one account")
            for number, policy in enumerate(policies, 1):
                name = f"{kind.lower()}-{number}.json"
                document = {"Version": "2012-10-17", "Statement": _with_sids(policy)}
                (folder / name).write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
                files[name] = _size(policy)

        best: dict[str, str] = {}
        for record in chosen.values():
            for name, verdict in record["aimed"].items():
                if study.RANK[verdict] > study.RANK[best.get(name, "NONE")]:
                    best[name] = verdict
        untestable = {n: why for (c, n), why in UNTESTABLE.items() if c == root.name}
        manifest = {
            "collection": root.name,
            "files": files,
            "expected": {
                name: (
                    "not testable here"
                    if name in untestable
                    else _EXPECT.get(best.get(name, ""), "ALLOWED")
                )
                for name, _, _ in study.SCENARIOS
            },
            "untestable": untestable,
            "statements": [
                {
                    "kind": r["kind"],
                    "sid": r["statement"].get("Sid", ""),
                    "sources": sorted(set(r["sources"])),
                    "aimed_at": r["aimed"],
                    "fill_ins": r.get("notes", []),
                }
                for r in chosen.values()
            ],
            "left_out": skipped,
        }
        (folder / "manifest.json").write_text(
            json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
        )
        rows.append(manifest)
    return rows


def write_summary(rows: list[dict], out: Path) -> None:
    names = [name for name, _, _ in study.SCENARIOS]
    short = {"BLOCKED": "B", "ALLOWED": "a", _OPEN: "?", "not testable here": "n/t"}
    lines = [
        "# What the live run should show",
        "",
        "Made by `study/live.py` from the static study. B = expected BLOCKED, a = expected",
        "ALLOWED, ? = depends on the values (the run decides), n/t = not testable in this sandbox.",
        "",
        "| Collection | Policies | " + " | ".join(str(i) for i in range(1, 13)) + " |",
        "|---|---|" + "---|" * 12,
    ]
    for row in rows:
        cells = " | ".join(short[row["expected"][name]] for name in names)
        lines.append(f"| {row['collection']} | {len(row['files'])} | {cells} |")
    lines += ["", "Statements left out, and why:", ""]
    for row in rows:
        for item in row["left_out"]:
            label = item["sid"] or "(no Sid)"
            lines.append(f"- {row['collection']}: `{item['source']}` {label}: {item['reason']}")
    (out / "expected.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    out = Path(sys.argv[2])
    rows = build(Path(sys.argv[1]), out)
    write_summary(rows, out)
    print(f"{len(rows)} collections, {sum(len(r['files']) for r in rows)} policies")


if __name__ == "__main__":
    main()
