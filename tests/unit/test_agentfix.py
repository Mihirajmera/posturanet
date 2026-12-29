"""Agent least privilege (FR-62): only unused tools go, and doubt changes nothing."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from ruamel.yaml import YAML
from typer.testing import CliRunner

from posturanet import agentfix
from posturanet.cli.app import app
from posturanet.errors import StageStop

POLICY = """\
# Release agent.
agent: release-bot
on_behalf_of: env:USER
default: approve   # anything else needs a human
rules:
  - id: read-only
    tools: ["get_*", "list_*"]
    decision: allow
  - id: no-main
    tools: [push_files]
    when: {arg: branch, matches: "^main$"}
    decision: deny
  - id: pushes
    tools: [push_files]
    decision: allow
  - id: never-delete
    tools: [delete_repo]
    decision: deny
"""
TOOLS = ("get_issue", "push_files", "merge_pr", "create_repo", "delete_repo", "get_secret")
START = datetime(2026, 9, 1, tzinfo=UTC)
Step = tuple[int, str, dict[str, Any]]  # day, type, fields


def _tools(*names: str, schema: str = "s") -> list[dict[str, str]]:
    return [{"name": n, "description_sha256": "d", "schema_sha256": schema} for n in names]


def _session(day: int, *calls: str, tools: Any = None, server: str = "github") -> list[Step]:
    sha = hashlib.sha256(POLICY.encode()).hexdigest()
    who = {"agent": "release-bot", "server": server}
    start = {**who, "recorder": "agent-flight-recorder 0.3.0", "policy_sha256": sha}
    out: list[Step] = [(day, "session-start", start)]
    out.append((day, "tools-listed", {**who, "tools": tools or _tools(*TOOLS)}))
    return out + [(day, "tool-call", {**who, "tool": c, "decision": "allow"}) for c in calls]


def _log(path: Path, steps: list[Step], key: Any = None) -> Path:
    import base64

    prev, lines = "0" * 64, []
    for i, (day, kind, fields) in enumerate(steps):
        at = (START + timedelta(days=day)).isoformat(timespec="milliseconds")
        e = {"seq": i, "time": at.replace("+00:00", "Z"), "type": kind, "prev": prev, **fields}
        text = json.dumps(e, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        e["hash"] = prev = hashlib.sha256(text.encode()).hexdigest()
        if key:
            e["sig"] = base64.b64encode(key.sign(bytes.fromhex(prev))).decode()
        lines.append(json.dumps(e))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


USED = [*_session(0, "get_issue", "push_files"), *_session(30, "get_issue", "push_files", "merge_pr")]  # fmt: skip # noqa: E501


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    (tmp_path / "bot.yaml").write_text(POLICY, encoding="utf-8", newline="\n")
    return tmp_path


def _plan(repo: Path, steps: list[Step]) -> agentfix.AgentFix:
    return agentfix.plan(repo, [_log(repo / "a.jsonl", steps)], Path("bot.yaml"))


def test_denies_only_the_tools_never_called(repo: Path) -> None:
    fix = _plan(repo, USED)
    ((path, contract, _),) = fix.contracts
    assert [t.tool for t in contract.must_allow] == ["get_issue", "push_files"]
    assert [t.tool for t in contract.needs_review] == ["merge_pr"]  # once: kept, for a look
    assert [t.tool for t in contract.must_remove] == ["create_repo", "delete_repo", "get_secret"]
    assert contract.confidence == "medium" and not contract.signed
    rules = YAML(typ="safe").load(fix.after)["rules"]
    assert rules[0]["decision"] == "deny" and rules[0]["server"] == "github"
    assert rules[0]["tools"] == ["create_repo", "get_secret"]  # delete_repo is refused already
    assert rules[1:] == YAML(typ="safe").load(POLICY)["rules"]
    assert "# Release agent.\n" in fix.after and "# anything else needs a human" in fix.after
    assert (repo / "bot.yaml").read_text(encoding="utf-8") == POLICY  # nothing written yet
    assert [p.name for p in agentfix.write(fix)] == ["release-bot.github.yaml", "bot.yaml"]
    assert "must_remove" in path.read_text(encoding="utf-8")


def test_a_refused_call_is_a_tool_the_agent_needs(repo: Path) -> None:
    steps = [*USED]
    steps.append((30, "tool-call", {"agent": "release-bot", "server": "github", "tool": "create_repo", "decision": "deny"}))  # fmt: skip # noqa: E501
    assert "create_repo" not in _plan(repo, steps).after


def test_a_tool_a_person_keeps_stays(repo: Path) -> None:
    path = agentfix.write(_plan(repo, USED))[0]
    (repo / "bot.yaml").write_text(POLICY, encoding="utf-8", newline="\n")
    text = path.read_text(encoding="utf-8")
    text = text.replace("must_allow:\n", "must_allow:\n  - tool: get_secret\n    owner: dana\n")
    text = text.replace("status: draft", "status: approved")
    path.write_text(text, encoding="utf-8")
    fix = _plan(repo, USED)
    assert "get_secret" not in fix.after and "create_repo" in fix.after
    assert path not in agentfix.write(fix)  # approved: never overwritten
    assert path.read_text(encoding="utf-8") == text


@pytest.mark.parametrize(
    ("steps", "reason"),
    [
        (_session(0, "get_issue") + _session(5, "get_issue"), "covers 5 days"),
        (_session(0) + _session(30, tools=_tools(*TOOLS, schema="new")), "changed its tools"),
        (_session(0) + _session(30, tools=_tools("get_issue")), "changed its tools"),
        (USED[:1] + USED[4:5], "doesn't show which tools"),
        (USED[1:], "without the start"),
        ([(0, "session-start", {**USED[0][2], "recorder": "other 9.0"})], "version"),
        ([(0, "session-start", {**USED[0][2], "agent": "someone"})], "no session of release-bot"),
        ([*USED, (31, "session-start", {**USED[0][2], "policy_sha256": "x"})], "isn't the policy"),
        (_session(0, tools=_tools("a\nb: c")), "a tool name"),
        ([], "is empty"),
    ],
)
def test_doubt_stops(repo: Path, steps: list[Step], reason: str) -> None:
    with pytest.raises(StageStop, match=reason):
        _plan(repo, steps)


def test_an_edited_log_stops(repo: Path) -> None:
    log = _log(repo / "a.jsonl", USED)
    lines = log.read_text(encoding="utf-8").splitlines()
    for bad in (
        [*lines[:3], lines[3].replace("push_files", "get_secret"), *lines[4:]],
        lines[:3] + lines[4:],
        [*lines, "not json"],
    ):
        log.write_text("\n".join(bad), encoding="utf-8")
        with pytest.raises(StageStop, match="was changed after"):
            agentfix.plan(repo, [log], Path("bot.yaml"))


def test_signatures(repo: Path) -> None:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key, other = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    pub = repo / "k.pub"
    pub.write_bytes(
        key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )
    steps = [*USED, *_session(70, "get_issue")]
    good = agentfix.plan(repo, [_log(repo / "a.jsonl", steps, key)], Path("bot.yaml"), pub)
    assert good.contracts[0][1].confidence == "high"
    for signer in (other, None):
        with pytest.raises(StageStop, match="isn't signed with this key"):
            agentfix.plan(repo, [_log(repo / "a.jsonl", steps, signer)], Path("bot.yaml"), pub)


def test_crlf_and_a_server_with_pattern_characters(repo: Path) -> None:
    (repo / "bot.yaml").write_bytes(POLICY.replace("\n", "\r\n").encode())
    fix = _plan(repo, USED)
    assert fix.after.count("\n") == fix.after.count("\r\n")
    assert agentfix._matches({"tools": [agentfix._glob("a[1]*")]}, "s", "a[1]*")
    assert not agentfix._matches({"tools": [agentfix._glob("a[1]*")]}, "s", "a1x")


def test_flow_style_rules_and_a_second_run_stop(repo: Path) -> None:
    agentfix.write(_plan(repo, USED))
    changed = (repo / "bot.yaml").read_text(encoding="utf-8")
    with pytest.raises(StageStop, match="already has"):
        agentfix._narrow(changed, "bot.yaml", [])
    contracts = [c for _, c, _ in _plan_contracts(repo)]
    flow = "agent: release-bot\ndefault: allow\nrules: [{id: a, tools: [x], decision: allow}]\n"
    with pytest.raises(StageStop, match="one per line"):
        agentfix._narrow(flow, "bot.yaml", contracts)


def _plan_contracts(repo: Path) -> list[Any]:
    (repo / "bot.yaml").write_text(POLICY, encoding="utf-8", newline="\n")
    return _plan(repo, USED).contracts


def test_command(repo: Path) -> None:
    log = _log(repo / "a.jsonl", USED)
    args = ["agent", "fix", "--log", str(log), "--policy", "bot.yaml", "--repo", str(repo)]
    shown = CliRunner().invoke(app, args)
    assert shown.exit_code == 0, shown.output
    assert "removes" in shown.output and "--write" in shown.output
    assert (repo / "bot.yaml").read_text(encoding="utf-8") == POLICY
    wrote = CliRunner().invoke(app, [*args, "--write", "--format", "json"])
    doc = json.loads(wrote.output)
    assert doc["policy_changes"] and "bot.yaml" in doc["written"]
    _log(repo / "a.jsonl", USED[:4])
    stopped = CliRunner().invoke(app, args)
    assert stopped.exit_code == 3 and "Nothing was changed" in stopped.output
