"""AI agent hooks: check an agent's change before or right after it makes it.

Claude Code calls `posturanet hook claude-code`:
- as a PostToolUse hook on Edit/Write. The check is `gate.check_source` (offline, no plan, no
  AWS), limited to the edited file: a `.tf` file or a CloudFormation/SAM template; other YAML
  and JSON files are left alone.
- as a PreToolUse hook on Bash (FR-55). A command that destroys infrastructure or data
  (`terraform destroy`, `apply -auto-approve`, `aws rds delete-db-instance`, ...), or opens access
  from the AWS CLI (FR-61), is sent back
  to the user to approve instead of running on the agent's say-so. So is a Python script that
  changes AWS through boto3 and isn't committed as it is now: nobody has reviewed it.
- as a PreToolUse hook on Edit/Write. An edit to a contract, `.posturanet.yml` or the
  accepted-risk exceptions is sent to the user to approve, so an agent can't weaken the rules
  it is checked against.

Limits: an edit made through Bash (`sed -i`, `cat >`) isn't seen by the PostToolUse check, and
the command patterns are a guard rail, not a sandbox. `contract check --plan` in CI is the
check to rely on.

The event JSON is untrusted data: only `hook_event_name`, `tool_name`, `tool_input.file_path`,
`tool_input.command` and `cwd` are read from it.
"""

from __future__ import annotations

import json
from pathlib import Path

from posturanet.agentfix import AGENTS_DIR
from posturanet.cfn import template as cfn_template
from posturanet.destructive import changes_by_sdk, destructive_command, python_scripts
from posturanet.errors import PosturaNetError
from posturanet.gate import GateResult, check_source
from posturanet.models.config import load_config
from posturanet.outcomes import EXCEPTIONS_FILE
from posturanet.output.console import render_gate
from posturanet.source_diff import committed

CONFIG_FILE = ".posturanet.yml"
TF_SUFFIXES = (".tf", ".tf.json", ".tofu", ".tofu.json", ".tfvars", ".tfvars.json")
EDIT_TOOLS = ("Edit", "Write", "MultiEdit")


def find_repo(file: Path, fallback: Path) -> Path:
    """Nearest directory above `file` holding `.posturanet.yml`, else `fallback`."""
    for parent in file.resolve().parents:
        if (parent / CONFIG_FILE).is_file():
            return parent
    return fallback


def _event(event_text: str) -> dict[str, object]:
    try:
        event = json.loads(event_text)
    except (json.JSONDecodeError, RecursionError):
        return {}
    return event if isinstance(event, dict) else {}


def _target(event: dict[str, object]) -> Path | None:
    tool_input = event.get("tool_input")
    path = tool_input.get("file_path") if isinstance(tool_input, dict) else None
    return Path(path) if isinstance(path, str) and path else None


def _edited_file(event: dict[str, object]) -> Path | None:
    file = _target(event)
    if file is None:
        return None
    # .tf.json and OpenTofu files are Terraform too; the gate reports them UNKNOWN
    if file.name.endswith(TF_SUFFIXES) or cfn_template.maybe_template(file) is not None:
        return file
    return None  # any other file, including YAML/JSON that isn't a CloudFormation template


def _guards_file(file: Path, repo: Path) -> bool:
    """True for the files that decide what the gate allows: the config (allow_destroy), the
    accepted-risk exceptions and the contracts. An agent shouldn't change them on its own."""
    root = find_repo(file, repo)
    try:
        config, _ = load_config(root)
        contracts = config.contracts.dir
    except PosturaNetError:
        contracts = "posturanet/contracts"
    target = file.resolve()
    guarded = [root / CONFIG_FILE, root / EXCEPTIONS_FILE]
    return target in {p.resolve() for p in guarded} or any(
        target.is_relative_to((root / d).resolve()) for d in (contracts, AGENTS_DIR)
    )


def _ask(reason: str) -> str:
    out = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "ask",
            "permissionDecisionReason": reason,
        }
    }
    return json.dumps(out) + "\n"


def _pre_edit(event: dict[str, object], repo: Path) -> str:
    file = _target(event)
    if file is None or not _guards_file(file, repo):
        return ""
    return _ask(
        f"PosturaNet: {file.name} decides what the contract check allows. A person should "
        "approve this change; an agent must not weaken a contract or allow_destroy on its own."
    )


def _context(text: str) -> str:
    return json.dumps(
        {"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": text}}
    )


def check_edit(file: Path, repo: Path) -> GateResult | str:
    root = find_repo(file, repo)
    try:
        config, _ = load_config(root)
        return check_source(root, config, [file])
    except PosturaNetError as exc:
        return f"PosturaNet could not check {file.name}: {exc}"


def _unreviewed_script(command: str, cwd: Path) -> str | None:
    """What a script the command runs does to AWS, when the script isn't committed as it is."""
    for name in python_scripts(command):
        file = cwd / name
        if not file.is_file() or committed(file):
            continue
        if what := changes_by_sdk(file.read_text(encoding="utf-8", errors="replace")):
            return f"runs {file.name}, which isn't committed and {what}"
    return None


def _pre_bash(event: dict[str, object], repo: Path) -> str:
    tool_input = event.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if not isinstance(command, str):
        return ""
    cwd = event.get("cwd")
    here = Path(cwd) if isinstance(cwd, str) and cwd else repo
    what = destructive_command(command) or _unreviewed_script(command, here)
    if what is None:
        return ""
    return _ask(
        f"PosturaNet: this command {what}. A person should approve it after reading the plan. "
        "Prefer a plan the user reviews (terraform plan -out, then terraform apply of that plan)."
    )


def claude_code(event_text: str, repo: Path) -> str:
    """Hook stdout. Empty when there is nothing to say. Never raises: an unexpected error is
    reported as UNKNOWN (after an edit) or a question to the user (before a tool runs), since a
    crashed hook would let the tool call through unchecked."""
    event = _event(event_text)
    try:
        return _claude_code(event, repo)
    except Exception as exc:  # noqa: BLE001 (fail closed, see docstring)
        why = f"PosturaNet could not check this ({type(exc).__name__}); review it by hand."
        if event.get("hook_event_name") == "PreToolUse":
            return _ask(why)
        return _context(why) + "\n"


def _claude_code(event: dict[str, object], repo: Path) -> str:
    if event.get("hook_event_name") == "PreToolUse":
        if event.get("tool_name") == "Bash":
            return _pre_bash(event, repo)
        return _pre_edit(event, repo) if event.get("tool_name") in EDIT_TOOLS else ""
    file = _edited_file(event)
    if file is None or not file.is_file():
        return ""
    result = check_edit(file, repo)
    if isinstance(result, str):
        return _context(result) + "\n"
    if not result.results:
        return ""
    report = render_gate(result, ascii_mode=True, framed=False)
    if result.status == "BLOCK":
        reason = (
            report
            + "\nThis edit removes access that real usage depends on, opens access, or deletes "
            "data or its guards. Revert or adjust the change, or ask the user to approve it: in "
            "the contract, with the owner's approval, or in .posturanet.yml. Do not edit the "
            "contract yourself, or .posturanet.yml."
        )
        return json.dumps({"decision": "block", "reason": reason}) + "\n"
    if result.status == "UNKNOWN":
        then = (
            "Run `posturanet contract check --plan plan.json` before relying on it."
            if file.suffix in (".tf", ".tfvars")
            else "Keep contracted properties as literal values the template parses, or ask the "
            "user to review the change against the contract."
        )
        return (
            _context(
                report + "\nPosturaNet could not judge this edit from the source alone. " + then
            )
            + "\n"
        )
    return ""
