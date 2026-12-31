"""The agent fix beyond its policy (FR-62): MCP config, pull request, and the check after it."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from ruamel.yaml import YAML
from test_agentfix import POLICY, USED, Step, _log, _session
from typer.testing import CliRunner

from fakes import FakeGitHub
from posturanet import agentfix
from posturanet.cli.app import app
from posturanet.deliver.github import GitHub
from posturanet.errors import StageStop
from posturanet.mcpconfig import narrow

FS = "@modelcontextprotocol/server-filesystem"
PASSWORD = "not-a-real-token-1"


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    (tmp_path / "bot.yaml").write_text(POLICY, encoding="utf-8", newline="\n")
    return tmp_path


def _config(*args: str, env: dict[str, str] | None = None, key: str = "mcpServers") -> str:
    server: dict[str, Any] = {"command": "npx", "args": list(args)}
    if env:
        server["env"] = env
    return json.dumps({key: {"files": server}}, indent=2) + "\n"


def _args(text: str) -> list[str]:
    return json.loads(text)["mcpServers"]["files"]["args"]


def _narrow(text: str, calls: Any, repo: Path, name: str = ".mcp.json") -> tuple[str, list[str]]:
    return narrow(text, repo / name, repo, {"files": calls})


def test_folders_are_cut_to_what_was_used(tmp_path: Path) -> None:
    text = _config("-y", f"{FS}@1.0.0", "/home/dev", "/etc")
    calls = [
        ("read_text_file", {"path": "/home/dev/app/src/a.py"}),
        ("list_directory", {"path": "/home/dev/app"}),
        ("read_multiple_files", {"paths": ["/home/dev/app/b", "/home/dev/app/docs/c"]}),
        ("move_file", {"source": "/home/dev/app/x", "destination": "/home/dev/app/y"}),
        ("list_allowed_directories", {}),
    ]
    out, notes = _narrow(text, calls, tmp_path)
    assert _args(out) == ["-y", f"{FS}@1.0.0", "/home/dev/app"] and not notes


@pytest.mark.parametrize(
    "call",
    [
        ("read_text_file", None),  # the policy records only a digest
        ("read_text_file", {"path": "src/a.py"}),
        ("read_text_file", {"path": "/home/dev/../other/a"}),
        ("read_text_file", {"path": "/home/dev/a… [20 more characters]"}),
        ("some_new_tool", {"file": "/home/dev/a"}),
    ],
)
def test_a_path_the_log_does_not_show_changes_nothing(tmp_path: Path, call: Any) -> None:
    text = _config("-y", f"{FS}@1.0.0", "/home/dev")
    out, notes = _narrow(text, [("read_text_file", {"path": "/home/dev/app/a"}), call], tmp_path)
    assert out == text and "weren't narrowed" in notes[0]


def test_a_server_is_never_removed(tmp_path: Path) -> None:
    text = _config("-y", "pkg@1.0.0")
    out, notes = _narrow(text, [], tmp_path)
    assert out == text and "resources" in notes[0]
    out, notes = narrow(text, tmp_path / ".mcp.json", tmp_path, {})
    assert out == text and "isn't in the log" in notes[0]


def test_a_package_is_pinned_only_to_the_locked_version(tmp_path: Path) -> None:
    text = _config("-y", "@acme/mcp@latest", "--port", "1")
    out, notes = _narrow(text, [("t", {})], tmp_path)
    assert out == text and "no fixed version" in notes[0]
    lock = {"packages": {"node_modules/@acme/mcp": {"version": "2.3.4"}}}
    (tmp_path / "package-lock.json").write_text(json.dumps(lock), encoding="utf-8")
    out, notes = _narrow(text, [("t", {})], tmp_path)
    assert _args(out) == ["-y", "@acme/mcp@2.3.4", "--port", "1"] and not notes
    # behind the recorder, whose own arguments stay as they are
    text = _config("proxy", "--server-name", "files", "--", "npx", "-y", "@acme/mcp")
    text = text.replace('"command": "npx"', '"command": "afr"')
    assert _args(_narrow(text, [("t", {})], tmp_path)[0])[-1] == "@acme/mcp@2.3.4"


@pytest.mark.parametrize(
    ("file", "expected"),
    [
        (".mcp.json", "${GITHUB_TOKEN}"),
        (".vscode/mcp.json", "${env:GITHUB_TOKEN}"),
        (".cursor/mcp.json", PASSWORD),  # its syntax isn't confirmed: told, not edited
    ],
)
def test_a_written_credential(tmp_path: Path, file: str, expected: str) -> None:
    text = _config("-y", "a@1.0.0", env={"GITHUB_TOKEN": PASSWORD, "MODE": "read"}, key="servers")
    out, notes = _narrow(text, [("t", {})], tmp_path, file)
    assert json.loads(out)["servers"]["files"]["env"] == {"GITHUB_TOKEN": expected, "MODE": "read"}
    assert "GITHUB_TOKEN" in notes[0] and PASSWORD not in notes[0]


@pytest.mark.parametrize("text", ["{}", "[]", "// c\n{}", '{"mcpServers": {"a": {}, "a": {}}}'])
def test_an_unreadable_config_stops(tmp_path: Path, text: str) -> None:
    with pytest.raises(StageStop, match="can't be read"):
        _narrow(text, [], tmp_path)


def _with_config(repo: Path) -> agentfix.AgentFix:
    text = _config("-y", "a@1.0.0", env={"API_KEY": PASSWORD})
    (repo / ".mcp.json").write_text(text, encoding="utf-8", newline="\n")
    log = _log(repo / "a.jsonl", USED)
    return agentfix.plan(repo, [log], Path("bot.yaml"), mcp_config=Path(".mcp.json"))


def test_the_command_never_prints_a_credential(repo: Path) -> None:
    _with_config(repo)
    args = ["agent", "fix", "--log", str(repo / "a.jsonl"), "--policy", "bot.yaml"]
    args += ["--mcp-config", ".mcp.json", "--repo", str(repo)]
    for extra in ([], ["--format", "json"], ["--write"]):
        shown = CliRunner().invoke(app, [*args, *extra])
        assert shown.exit_code == 0 and PASSWORD not in shown.output
    assert "${API_KEY}" in (repo / ".mcp.json").read_text(encoding="utf-8")


def _open(fix: agentfix.AgentFix, repo: Path, fake: FakeGitHub) -> Any:
    http = httpx.Client(
        base_url="https://api.github.com", transport=httpx.MockTransport(fake.handler)
    )
    gh = GitHub("t", "acme/infra", http)
    return agentfix.open_pr(fix, repo, gh, base="main", labels=["posturanet"], max_open=5)


def test_the_pull_request(repo: Path) -> None:
    fix = _with_config(repo)
    main = {"bot.yaml": POLICY, ".mcp.json": (repo / ".mcp.json").read_text(encoding="utf-8")}
    fake = FakeGitHub(main)
    first = _open(fix, repo, fake)
    assert first.action == "opened"
    assert fake.files[(first.branch, "bot.yaml")] == fix.after
    assert (first.branch, "posturanet/agents/release-bot.github.yaml") in fake.files
    body = fake.prs[0]["body"]
    assert "`create_repo`" in body and "agent verify" in body and PASSWORD not in body
    assert _open(fix, repo, fake).action == "unchanged"  # no second pull request
    assert (repo / "bot.yaml").read_text(encoding="utf-8") == POLICY  # the checkout stays


def test_the_pull_request_stops_when_the_base_moved(repo: Path) -> None:
    fake = FakeGitHub({"bot.yaml": POLICY + "# newer\n"})
    fix = agentfix.plan(repo, [_log(repo / "a.jsonl", USED)], Path("bot.yaml"))
    with pytest.raises(StageStop, match="differs from the local checkout"):
        _open(fix, repo, fake)
    assert not fake.writes


def _after(repo: Path, *results: tuple[str, str, bool]) -> agentfix.Verified:
    """Merge the fix, then record (tool, rule that refused it, was it an error)."""
    agentfix.write(agentfix.plan(repo, [_log(repo / "a.jsonl", USED)], Path("bot.yaml")))
    sha = hashlib.sha256((repo / "bot.yaml").read_bytes()).hexdigest()
    steps: list[Step] = _session(40)
    steps[0][2]["policy_sha256"] = sha
    for tool, refused_by, error in results:
        who = {"server": "github", "tool": tool}
        decision = {"decision": "deny", "rule": refused_by} if refused_by else {"decision": "allow"}
        steps.append((40, "tool-call", {"agent": "release-bot", **who, **decision}))
        if not refused_by:
            steps.append((40, "tool-result", {**who, "is_error": error}))
    return agentfix.verify(repo, [_log(repo / "b.jsonl", steps)], Path("bot.yaml"))


def test_verify(repo: Path) -> None:
    works = ("get_issue", "", False), ("push_files", "", False)
    ours = "posturanet-never-used-github"
    assert _after(repo, *works).status == "PASS"
    for results, status, reason in (
        ([*works, ("create_repo", ours, False)], "FAIL", "tried create_repo"),
        ([*works, ("push_files", "no-main", False)], "PASS", "worked"),  # the team's own rule
        ([works[0]], "UNKNOWN", "hasn't been used"),
        ([works[0], ("push_files", "", True)], "UNKNOWN", "only returned errors"),
    ):
        (repo / "bot.yaml").write_text(POLICY, encoding="utf-8", newline="\n")
        result = _after(repo, *results)
        assert result.status == status and reason in " ".join(result.reasons)


def test_verify_needs_sessions_from_after_the_fix(repo: Path) -> None:
    with pytest.raises(StageStop, match="there is no fix to check"):
        agentfix.verify(repo, [_log(repo / "a.jsonl", USED)], Path("bot.yaml"))
    agentfix.write(agentfix.plan(repo, [repo / "a.jsonl"], Path("bot.yaml")))
    args = ["agent", "verify", "--log", str(repo / "a.jsonl"), "--policy", "bot.yaml"]
    old = CliRunner().invoke(app, [*args, "--repo", str(repo)])
    assert old.exit_code == 3 and "no session" in old.output


ALLOWS = POLICY.replace("tools: [delete_repo]\n    decision: deny", "tools: [merge_pr]\n    decision: allow")  # fmt: skip # noqa: E501


def test_a_person_approves_what_changes_something(repo: Path) -> None:
    (repo / "bot.yaml").write_text(ALLOWS, encoding="utf-8", newline="\n")
    steps = copy.deepcopy(USED)
    for _, kind, fields in steps:
        if kind == "session-start":
            fields["policy_sha256"] = hashlib.sha256(ALLOWS.encode()).hexdigest()
    log = [_log(repo / "a.jsonl", steps)]
    assert "approve" not in agentfix.plan(repo, log, Path("bot.yaml")).after.split("rules:")[1]
    fix = agentfix.plan(repo, log, Path("bot.yaml"), approve_writes=True)
    rules = YAML(typ="safe").load(fix.after)["rules"]
    assert [r["decision"] for r in rules[:2]] == ["deny", "approve"]
    assert rules[1]["tools"] == ["merge_pr"] and fix.approves == ["merge_pr on github"]
    # the team refuses push_files to main: a rule on top would let a person approve that
    assert any("push_files" in n and "by hand" in n for n in fix.notes)
    assert "`merge_pr on github`" in agentfix.pr_body(fix, repo)


@pytest.mark.parametrize(
    ("tool", "changes"),
    [
        ("create_issue", True),
        ("github__mergePullRequest", True),
        ("get_commit", False),
        ("listDeployments", False),
        ("frobnicate", None),
    ],
)
def test_what_a_tool_name_says(tool: str, changes: bool | None) -> None:
    assert agentfix._changes_something(tool) is changes


def test_undo_gives_back_only_what_was_refused(repo: Path) -> None:
    ours = "posturanet-never-used-github"
    result = _after(repo, ("create_repo", ours, False), ("create_repo", ours, False))
    fixed = (repo / "bot.yaml").read_text(encoding="utf-8")
    contract = "posturanet/agents/release-bot.github.yaml"
    main = {"bot.yaml": fixed, contract: (repo / contract).read_text(encoding="utf-8")}
    fake = FakeGitHub(main)
    http = httpx.Client(
        base_url="https://api.github.com", transport=httpx.MockTransport(fake.handler)
    )
    gh = GitHub("t", "acme/infra", http)
    pushed = agentfix.open_undo_pr(repo, Path("bot.yaml"), result, gh, base="main", labels=[])
    new = YAML(typ="safe").load(fake.files[(pushed.branch, "bot.yaml")])["rules"]
    old = YAML(typ="safe").load(fixed)["rules"]
    assert old[0]["tools"] == ["create_repo", "get_secret"]
    assert new == [{**old[0], "tools": ["get_secret"]}, *old[1:]]
    kept = YAML(typ="safe").load(fake.files[(pushed.branch, contract)])
    assert [t["tool"] for t in kept["must_remove"]] == ["delete_repo", "get_secret"]
    assert {"tool": "create_repo", "calls": 2, "sessions": 1, "last_seen": "2026-10-11"} in kept[
        "needs_review"
    ]
    assert "misled" in fake.prs[0]["body"] and "(2 refused)" in fake.prs[0]["body"]
    assert (repo / "bot.yaml").read_text(encoding="utf-8") == fixed  # the checkout stays


def test_undo_takes_the_whole_rule_out_or_stops(repo: Path) -> None:
    ours = "posturanet-never-used-github"
    result = _after(repo, ("create_repo", ours, False), ("get_secret", ours, False))
    ((_, before, after), _) = agentfix.undo(repo, Path("bot.yaml"), result)
    assert after == POLICY != before
    rewritten = (repo / "bot.yaml").read_text(encoding="utf-8").replace(f'"{ours}"', f"'{ours}'")
    (repo / "bot.yaml").write_text(rewritten, encoding="utf-8", newline="\n")
    with pytest.raises(StageStop, match="was rewritten"):
        agentfix.undo(repo, Path("bot.yaml"), result)
