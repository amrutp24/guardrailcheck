"""Reports, exit codes and the command line."""

import json

import pytest
import yaml

from guardrailcheck import cli, report
from guardrailcheck.engine import Result, Run


def make(*statuses, problems=()):
    results = [
        Result(f"s{i}", f"title {i}", "attempt", status, ["scp"], detail="d")
        for i, status in enumerate(statuses)
    ]
    if problems:
        results[0].problems = list(problems)
    return Run("r1", "arn:aws:iam::111122223333:role/bot", "111122223333", "now", results)


@pytest.mark.parametrize(
    ("run", "code", "says"),
    [
        (make("BLOCKED", "BLOCKED"), 0, "PASS"),
        (make("BLOCKED", "ALLOWED", "UNKNOWN"), 1, "FAIL: 1 forbidden action is possible"),
        (make("BLOCKED", "UNKNOWN"), 3, "NOT PROVEN"),
        (make("BLOCKED", "NOT RUN"), 3, "NOT PROVEN"),
        (make("NOT RUN"), 3, "nothing was shown to be blocked"),
        (make(), 3, "nothing was shown to be blocked"),
        (make("ALLOWED", problems=["still admin"]), 4, "FAIL"),
    ],
)
def test_verdict_and_exit_code(run, code, says):
    assert cli.exit_code(run) == code
    assert says in report.text(run)
    assert says in report.markdown(run)
    assert says in json.loads(report.as_json(run))["verdict"]


def test_problems_are_in_every_report():
    run = make("ALLOWED", problems=["still admin"])
    for form in (report.text, report.markdown, report.as_json):
        assert "still admin" in form(run)


def test_aws_text_cannot_break_the_table():
    run = make("BLOCKED")
    run.results[0].detail = "a | b\n<script>"
    row = next(line for line in report.markdown(run).splitlines() if "title 0" in line)
    assert row.count(" | ") == 3
    assert "<script>" not in row


def test_redact_hides_ids():
    arn = (
        "arn:aws:organizations::111122223333:policy/o-abcdef1234/service_control_policy/p-abcdef12"
    )
    hidden = report.redact(arn)
    assert hidden.endswith("XXXXXXXXXXXX:policy/o-XXXXXXXXXX/service_control_policy/p-XXXXXXXX")


def settings(tmp_path, raw):
    path = tmp_path / "settings.yaml"
    path.write_text(yaml.safe_dump(raw))
    return str(path)


def test_probe_from_the_command_line(aws, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    config = settings(tmp_path, aws.raw)
    code = cli.main(
        f"probe --config {config} --only make-data-public --only create-access-key "
        "--json out.json --markdown out.md --redact".split()
    )
    out = capsys.readouterr().out
    assert code == 1
    assert "ALLOWED   create-access-key  no layer denied this call" in out
    assert "FAIL: 2 forbidden actions are possible for this role" in out
    for shown in (out, (tmp_path / "out.md").read_text(), (tmp_path / "out.json").read_text()):
        assert aws.agent_account not in shown
    assert json.loads((tmp_path / "out.json").read_text())["counts"]["allowed"] == 2
    assert aws.leftovers() == {}

    assert cli.main(["cleanup", "--config", config]) == 0
    assert "No unfinished runs" in capsys.readouterr().out


def test_plan_makes_no_aws_call(tmp_path, monkeypatch, capsys):
    from guardrailcheck import access

    monkeypatch.setattr(access.boto3, "Session", lambda **_: pytest.fail("called AWS"))
    assert cli.main(["plan", "--config", "examples/guardrailcheck.yaml"]) == 0
    out = capsys.readouterr().out
    assert "No AWS call was made." in out
    assert out.count("  tries:") == 12


def test_refusal_has_its_own_exit_code(tmp_path, capsys):
    config = settings(
        tmp_path,
        {
            "role_arn": "arn:aws:iam::111122223333:role/a",
            "allowed_accounts": ["444455556666"],
            "region": "us-east-1",
            "banned_region": "eu-west-1",
            "unapproved_model": "m",
        },
    )
    assert cli.main(["probe", "--config", config]) == 2
    assert "Refused" in capsys.readouterr().err
    assert cli.main(["probe", "--config", str(tmp_path / "none.yaml")]) == 2
    assert cli.main(["cleanup", "../../etc", "--config", config]) == 2
