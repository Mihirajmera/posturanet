"""`posturanet` CLI. The only place that maps errors to exit codes (architecture doc 12)."""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, NoReturn, TextIO

import typer

from posturanet import __version__
from posturanet.aws.changeset import changeset_policy
from posturanet.aws.readonly import iam_policy
from posturanet.errors import PosturaNetError, StageStop, UsageError
from posturanet.evidence import FileSource
from posturanet.models import RunRecord
from posturanet.models.config import load_config
from posturanet.models.iam import IamApproval
from posturanet.outcomes import EXCEPTIONS_FILE, load_exceptions, outcome, runbook_for
from posturanet.output import banner, console
from posturanet.output.frame import Frame
from posturanet.output.style import Style, wants_color
from posturanet.output.symbols import to_ascii
from posturanet.pipeline import Context, Mode, run_fix

if TYPE_CHECKING:
    from posturanet.deliver.github import GitHub
    from posturanet.deliver.gitlab import GitLab
    from posturanet.gate import GateResult
    from posturanet.ingest import Entry, FindingsFile
    from posturanet.models.exceptions import AcceptedRisk

app = typer.Typer(
    name="posturanet",
    help="PosturaNet: evidence-backed Terraform fixes for cloud security findings.",
    add_completion=False,
)
contract_app = typer.Typer(help="Build and check behavior contracts.", no_args_is_help=True)
app.add_typer(contract_app, name="contract")
hook_app = typer.Typer(help="Editor and AI agent hooks.", no_args_is_help=True)
app.add_typer(hook_app, name="hook")
agent_app = typer.Typer(help="Least privilege for AI agents.", no_args_is_help=True)
app.add_typer(agent_app, name="agent")
fixes_app = typer.Typer(help="List the controls PosturaNet fixes.", no_args_is_help=True)
app.add_typer(fixes_app, name="fixes")
findings_app = typer.Typer(
    help="Read finding files from Security Hub (findings and remediation plans), Prowler, "
    "Checkov or Trivy.",
    no_args_is_help=True,
)
app.add_typer(findings_app, name="findings")
outcomes_app = typer.Typer(
    help="The opt-in outcome share: what it would send.", no_args_is_help=True
)
app.add_typer(outcomes_app, name="outcomes")


class OutputFormat(StrEnum):
    TEXT = "text"
    JSON = "json"


RepoOpt = Annotated[Path, typer.Option(help="Terraform repo root.")]
StateOpt = Annotated[
    Path | None, typer.Option(help="Local copy of the Terraform state (never commit it).")
]
EvidenceOpt = Annotated[
    Path | None,
    typer.Option("--evidence-file", help="Exported flow-log aggregate (JSON) instead of AWS."),
]
WindowOpt = Annotated[str | None, typer.Option(help="Evidence window, e.g. 90d.")]
FormatOpt = Annotated[OutputFormat, typer.Option("--format")]
AsciiOpt = Annotated[bool, typer.Option("--ascii", help="ASCII-only output.")]
ExceptionsOpt = Annotated[
    Path,
    typer.Option("--exceptions", help="Accepted risks: control, resource, owner, reason, expires."),
]


def _examples(*pairs: tuple[str, str]) -> str:
    """`--help` epilog: commands that are safe to copy, each with what it does."""
    lines = [line for cmd, what in pairs for line in (f"# {what}", f"$ {cmd}")]
    return "Examples:\n\n\b\n" + "\n".join(lines)  # \b: Click keeps these lines as written


def _version(value: bool) -> None:
    if value:
        typer.echo(f"PosturaNet {__version__}")
        raise typer.Exit(0)


def _banner(stream: TextIO) -> None:
    if banner.allowed(stream):
        console.write(banner.render(ascii_mode=console.wants_ascii(stream), width=_cols()), stream)


def _cols() -> int | None:
    """Terminal columns for a person at a terminal; None (no limit) for pipes and tests."""
    isatty = getattr(sys.stdout, "isatty", None)
    return shutil.get_terminal_size().columns if isatty and isatty() else None


def _frame(ascii_mode: bool = False) -> Frame:
    use_ascii = ascii_mode or console.wants_ascii(sys.stdout)
    return Frame(use_ascii, Style(wants_color(sys.stdout)), _cols())


def _framed(frame: Frame, lines: list[str]) -> None:
    text = "\n".join(lines) + "\n"
    console.write(to_ascii(text) if frame.ascii_mode else text)


@app.callback(invoke_without_command=True)
def _root(
    ctx: typer.Context,
    version: Annotated[
        bool, typer.Option("--version", callback=_version, is_eager=True, help="Show version.")
    ] = False,
) -> None:
    if ctx.invoked_subcommand is None:
        _banner(sys.stdout)
        typer.echo(ctx.get_help())
        raise typer.Exit(0)


def _window(value: str | None) -> int | None:
    if value is None:
        return None
    m = re.fullmatch(r"(\d+)d?", value.strip())
    if not m or not 1 <= int(m.group(1)) <= 400:
        raise UsageError(f"--window must look like 90d (1-400 days), got {value!r}")
    return int(m.group(1))


def _context(
    mode: Mode,
    repo: Path,
    state: Path | None,
    evidence_file: Path | None,
    window: str | None,
) -> Context:
    if not repo.is_dir():
        raise UsageError(f"--repo is not a directory: {repo}")
    if evidence_file is not None and not evidence_file.is_file():
        raise UsageError(f"--evidence-file not found: {evidence_file}")
    ctx = Context(
        mode=mode,
        state_path=state,
        evidence=FileSource(evidence_file) if evidence_file else None,
        window_days=_window(window),
    )
    if mode != "dry-run":
        from posturanet.aws.session import boto3_factory, changeset_client

        config, _ = load_config(repo)
        ctx.aws = boto3_factory(config.aws)
        ctx.changeset = changeset_client(config)  # None unless opted in
    return ctx


def _emit(record: RunRecord, output_format: OutputFormat, ascii_mode: bool) -> None:
    if output_format is OutputFormat.JSON:
        console.write(console.render_json(record))
    else:
        f = _frame(ascii_mode)
        text = console.render_text(record, ascii_mode=f.ascii_mode, style=f.style, width=f.width)
        console.write(text)
    raise typer.Exit(record.exit_code)


def _fail(exc: PosturaNetError) -> typer.Exit:
    typer.echo(f"error: {exc}", err=True)
    return typer.Exit(exc.exit_code)


@app.command(epilog=_examples(
    ("posturanet fix findings/EC2.13-sg-0a91f3c2.json --dry-run --repo infra/", "see the fix; no AWS, writes nothing"),  # noqa: E501 (copyable example)
    ("posturanet fix finding.json --dry-run --repo infra/ --evidence-file flows.json", "the full fix offline, from exported flow logs"),  # noqa: E501 (copyable example)
    ("posturanet fix finding.json --repo infra/", "read evidence with the read-only role and run terraform plan"),  # noqa: E501 (copyable example)
    ("posturanet fix finding.json --repo infra/ --open-pr", "open the PR when every check passes"),
    ("posturanet fix sg-0a91f3c2 --dry-run --repo infra/", "a security group id instead of a finding file"),  # noqa: E501 (copyable example)
))  # fmt: skip
def fix(
    target: Annotated[
        str, typer.Argument(help="Finding file (ASFF, OCSF, Checkov, Trivy) or a resource id.")
    ],
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="No AWS, GitHub or terraform plan; writes nothing.")
    ] = False,
    open_pr: Annotated[
        bool, typer.Option("--open-pr", help="Open or update the PR when every check passes.")
    ] = False,
    repo: RepoOpt = Path("."),
    state: StateOpt = None,
    evidence_file: EvidenceOpt = None,
    window: WindowOpt = None,
    output_format: FormatOpt = OutputFormat.TEXT,
    ascii_mode: AsciiOpt = False,
) -> None:
    """Turn a finding into a validated fix, and optionally a PR."""
    try:
        if dry_run and open_pr:
            raise UsageError("--dry-run and --open-pr can't be used together")
        mode: Mode = "dry-run" if dry_run else ("open-pr" if open_pr else "check")
        ctx = _context(mode, repo, state, evidence_file, window)
        config, _ = load_config(repo)
        record = run_fix(target, repo, config, ctx)
        if record.approvals and output_format is OutputFormat.TEXT and _interactive():
            record.next_steps = [s for s in record.next_steps if "at a terminal" not in s]
            _show(record, ascii_mode)
            approval = _ask_approval(record, ctx.clock().date().isoformat())
            if approval is None:
                typer.echo("Not approved. Nothing was changed.")
                raise typer.Exit(record.exit_code)
            # Preview first: the before and after, with no contract written and no PR.
            ctx.approval, ctx.preview = approval, True
            preview = run_fix(target, repo, config, ctx)
            if preview.result == "STOPPED":
                _emit(preview, output_format, ascii_mode)
            _show(preview, ascii_mode)
            question = "Approve this change" + (" and open the PR?" if open_pr else "?")
            if not typer.confirm(question, default=False):
                typer.echo("Not approved. Nothing was changed.")
                raise typer.Exit(3)
            if dry_run:  # a dry run writes nothing either way: the preview is the result
                typer.echo("Approved. This was a dry run, so nothing was written.")
                raise typer.Exit(0)
            ctx.preview = False
            record = run_fix(target, repo, config, ctx)
    except PosturaNetError as exc:
        raise _fail(exc) from exc
    _emit(record, output_format, ascii_mode)


def _interactive() -> bool:
    """A person at a terminal: never in CI, pipes or JSON output."""
    if any(os.environ.get(v) for v in banner._CI_VARS):
        return False
    return sys.stdin.isatty() and sys.stdout.isatty()


def _show(record: RunRecord, ascii_mode: bool) -> None:
    f = _frame(ascii_mode)
    console.write(
        console.render_text(record, ascii_mode=f.ascii_mode, style=f.style, width=f.width)
    )


def _ask_approval(record: RunRecord, today: str) -> IamApproval | None:
    """Ask about each stop a person can clear. None: they declined one."""
    import getpass

    reviewed: list[str] = []
    keep: list[str] = []
    typer.echo("\nYou can approve these here. Your answers go into the contract and the PR.\n")
    for item in record.approvals:
        if item.kind == "untracked":
            ns = item.name.split(":", 1)[0]
            typer.echo(f"{item.name}: IAM doesn't record whether it's used.")
            if typer.confirm(f"Keep {item.name}?", default=True):
                keep.append(item.name)
            elif typer.confirm(
                f"Remove {item.name}? Anything that passes roles breaks", default=False
            ):
                reviewed.append(ns)
            else:
                return None
            continue
        seen = ", ".join(item.used) or "none"
        typer.echo(f"{item.name}: actions seen in use: {seen}")
        typer.echo(
            f"  IAM doesn't record {item.name} data actions (object or item reads and writes). "
            f"After the fix, any {item.name} action not kept is denied."
        )
        while True:
            more = typer.prompt(
                f"  Other {item.name} actions to keep, comma-separated (Enter for none)",
                default="",
                show_default=False,
            )
            extra = [a.strip() for a in more.split(",") if a.strip()]
            bad = [a for a in extra if not _ACTION.match(a) or a.split(":")[0].lower() != item.name]
            if not bad:
                break
            typer.echo(
                f"  not {item.name} actions: {', '.join(bad)} (for example {item.name}:GetObject)"
            )
        if not typer.confirm(f"Approve the {item.name} action list?", default=False):
            return None
        reviewed.append(item.name)
        keep += extra
    return IamApproval(reviewed_services=reviewed, keep=keep, by=getpass.getuser(), at=today)


_ACTION = re.compile(r"^[a-z0-9-]+:[A-Za-z0-9]+$")


@contract_app.command("build", epilog=_examples(
    ("posturanet contract build sg-0a91f3c2 --repo infra/", "draft the contract from flow logs"),
    ("posturanet contract build sg-0a91f3c2 --repo infra/ --dry-run", "show it; write nothing"),
    ("posturanet contract build --all --repo infra/", "every security group, S3 bucket and IAM policy in the state"),  # noqa: E501 (copyable example)
))  # fmt: skip
def contract_build(
    target: Annotated[
        str | None,
        typer.Argument(
            help="Finding file, security group id, or CONTROL:resource (S3.8:my-bucket)."
        ),
    ] = None,
    build_all: Annotated[
        bool,
        typer.Option(
            "--all",
            help="Every security group, S3 bucket and IAM policy in the state (or in the "
            "CloudFormation templates), each from its own evidence.",
        ),
    ] = False,
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Don't write the contract.")] = False,
    repo: RepoOpt = Path("."),
    state: StateOpt = None,
    evidence_file: EvidenceOpt = None,
    window: WindowOpt = None,
    output_format: FormatOpt = OutputFormat.TEXT,
    ascii_mode: AsciiOpt = False,
) -> None:
    """Build a draft behavior contract from observed usage."""
    if build_all:
        _contract_build_all(target, dry_run, repo, state, evidence_file, window, output_format)
    if target is None:
        raise _fail(
            UsageError("give a finding file, a security group id, CONTROL:resource, or --all")
        )
    try:
        ctx = _context("dry-run" if dry_run else "check", repo, state, evidence_file, window)
        ctx.stop_after = "contract"
        ctx.command = "contract build"
        config, _ = load_config(repo)
        record = run_fix(target, repo, config, ctx)
    except PosturaNetError as exc:
        raise _fail(exc) from exc
    _emit(record, output_format, ascii_mode)


def _contract_build_all(
    target: str | None,
    dry_run: bool,
    repo: Path,
    state: Path | None,
    evidence_file: Path | None,
    window: str | None,
    output_format: OutputFormat,
) -> None:
    """One contract per security group, S3 bucket and IAM policy in the state. A resource that
    stops (no evidence, say) doesn't stop the rest. On CloudFormation: the ones a template
    defines, from the stack-resources export."""
    from posturanet import cfn
    from posturanet.locate import load_repo_state
    from posturanet.locate.backend import boto3_s3_fetch
    from posturanet.locate.tfstate import ids_of

    try:
        if target is not None:
            raise UsageError("use a target or --all, not both")
        if evidence_file is not None:  # FR-12: never reuse one resource's evidence for another
            raise UsageError("--all reads each resource's own evidence; --evidence-file holds one")
        mode: Mode = "dry-run" if dry_run else "check"
        probe = _context(mode, repo, state, None, window)
        config, _ = load_config(repo)
        if cfn.is_cloudformation(repo, config, state):
            # (resource, target) for what the templates define; SAM-generated ones have no source
            prefix = {cfn.SG_TYPE: "", cfn.BUCKET_TYPE: "S3.8:", cfn.POLICY_TYPE: "IAM.21:"}
            rows = cfn.template_rows(repo, config, state, list(prefix))
            targets = [
                (str(r["PhysicalResourceId"]), prefix[r["ResourceType"]] + r["PhysicalResourceId"])
                for r in rows
            ]
            if not targets:
                raise UsageError(
                    "no security group, bucket or managed policy in the stack-resources export "
                    "is defined in a template here"
                )
        else:
            s3_fetch = boto3_s3_fetch(probe.aws) if probe.aws is not None else None
            tf_state, _ = load_repo_state(repo, config, state, s3_fetch)
            # (resource, target): S3 and IAM need a control to pick their fix type
            targets = [(sg, sg) for sg in ids_of(tf_state, "aws_security_group")]
            targets += [(b, f"S3.8:{b}") for b in ids_of(tf_state, "aws_s3_bucket")]
            targets += [(a, f"IAM.21:{a}") for a in ids_of(tf_state, "aws_iam_policy")]
            if not targets:
                raise UsageError(
                    "no security group, S3 bucket or IAM policy in the Terraform state"
                )
        records = []
        for resource, t in targets:
            ctx = _context(mode, repo, state, None, window)
            ctx.stop_after, ctx.command = "contract", "contract build"
            records.append((resource, run_fix(t, repo, config, ctx)))
    except PosturaNetError as exc:
        raise _fail(exc) from exc
    if output_format is OutputFormat.JSON:
        rows = [{"resource": t, "result": r.result, "detail": r.result_detail} for t, r in records]
        console.write(json.dumps(rows, indent=2) + "\n")
    else:
        f = _frame()
        n = len(records)
        title = f"{n} resource{'s' if n != 1 else ''}"
        lines = f.open(console.header("contract build", title, f.style))
        w = max(24, *(len(t) for t, _ in records))
        table = [f"{t:<{w}} {r.result:<10} {r.result_detail}" for t, r in records]
        lines += f.box("Contracts", table)
        built = sum(r.exit_code == 0 for _, r in records)
        lines += f.close(
            "Dry run: nothing written."
            if dry_run
            else f"{built} of {n} built. Review each draft before you commit it."
        )
        _framed(f, lines)
    raise typer.Exit(max(r.exit_code for _, r in records))


_GATE_EXIT = {"PASS": 0, "BLOCK": 5, "UNKNOWN": 3}


def _gitlab_env(flag: str) -> GitLab:
    from posturanet.deliver.gitlab import DEFAULT_URL, GitLab

    token = os.environ.get("GITLAB_TOKEN")
    project = os.environ.get("CI_PROJECT_PATH")
    if not token or not project:
        raise UsageError(f"{flag} needs GITLAB_TOKEN and CI_PROJECT_PATH (set in GitLab CI)")
    return GitLab(token, project, os.environ.get("CI_SERVER_URL") or DEFAULT_URL)


def _publish_status(result: GateResult, sha: str | None) -> None:
    from posturanet.deliver.checks import publish

    head = sha or os.environ.get("CI_COMMIT_SHA")
    if not head:
        raise UsageError("--gitlab-status needs --sha (or CI_COMMIT_SHA)")
    publish(_gitlab_env("--gitlab-status"), result, head)


def _publish_check(result: GateResult, sha: str | None) -> str:
    from posturanet.deliver.checks import publish
    from posturanet.deliver.github import GitHub

    token = os.environ.get("GITHUB_TOKEN")
    repo_slug = os.environ.get("GITHUB_REPOSITORY")
    head = sha or os.environ.get("GITHUB_SHA")
    if not token or not repo_slug or not head:
        raise UsageError(
            "--github-check needs GITHUB_TOKEN, GITHUB_REPOSITORY and --sha (or GITHUB_SHA)"
        )
    return publish(GitHub(token, repo_slug), result, head)


def _comment(
    result: GateResult, pr: int, check_url: str | None, *, gitlab: bool = False
) -> str | None:
    """The PR comment is a courtesy: if it can't be written (fork PR, missing permission), warn
    and keep the check's own result and exit code."""
    from posturanet.deliver.checks import comment
    from posturanet.deliver.github import GitHub

    try:
        if gitlab:
            forge: GitHub | GitLab = _gitlab_env("--gitlab-comment")
        else:
            token = os.environ.get("GITHUB_TOKEN")
            repo_slug = os.environ.get("GITHUB_REPOSITORY")
            if not token or not repo_slug:
                raise UsageError("--github-comment needs GITHUB_TOKEN and GITHUB_REPOSITORY")
            forge = GitHub(token, repo_slug)
    except UsageError as exc:
        typer.echo(f"warning: {exc}", err=True)
        return None
    try:
        return comment(forge, result, pr, check_url)
    except StageStop as exc:
        typer.echo(f"warning: PR comment not written: {exc.reason}", err=True)
        return None


@contract_app.command("check", epilog=_examples(
    ("posturanet contract check --source --repo infra/", "offline, from the edited .tf files"),
    ("posturanet contract check --source --file infra/sg.tf", "only groups in one file"),
    ("posturanet contract check --source --file templates/net.yaml", "one CloudFormation template"),
    ("terraform show -json plan.out > plan.json && posturanet contract check --plan plan.json", "in CI, from a plan"),  # noqa: E501 (copyable example)
))  # fmt: skip
def contract_check(
    plan: Annotated[
        Path | None, typer.Option("--plan", help="`terraform show -json` output.")
    ] = None,
    source: Annotated[
        bool,
        typer.Option(
            "--source",
            help="Check the Terraform or CloudFormation source instead of a plan (offline).",
        ),
    ] = False,
    files: Annotated[
        list[Path] | None,
        typer.Option(
            "--file", help="With --source: only resources defined in this .tf file or template."
        ),
    ] = None,
    github_check: Annotated[
        bool, typer.Option("--github-check", help="Publish the result as a GitHub check run.")
    ] = False,
    sha: Annotated[str | None, typer.Option(help="Commit for the check run.")] = None,
    github_comment: Annotated[
        int | None,
        typer.Option(
            "--github-comment",
            metavar="PR",
            help="Also keep one comment on this PR up to date (needs pull-requests:write).",
        ),
    ] = None,
    gitlab_status: Annotated[
        bool,
        typer.Option(
            "--gitlab-status",
            help="Set the result as a GitLab commit status (BLOCK and UNKNOWN are failed).",
        ),
    ] = False,
    gitlab_comment: Annotated[
        int | None,
        typer.Option(
            "--gitlab-comment",
            metavar="MR",
            help="Also keep one note on this GitLab merge request up to date.",
        ),
    ] = None,
    repo: RepoOpt = Path("."),
    output_format: FormatOpt = OutputFormat.TEXT,
    ascii_mode: AsciiOpt = False,
) -> None:
    """Check a change against the contracts in the repo. Exit 5 on BLOCK, 3 on UNKNOWN."""
    from posturanet.gate import check_plan, check_source

    try:
        if (plan is not None) == source:
            raise UsageError("use exactly one of --plan or --source")
        if files and not source:
            raise UsageError("--file only works with --source")
        config, _ = load_config(repo)
        if plan is not None:
            if not plan.is_file():
                raise UsageError(f"--plan not found: {plan}")
            try:
                plan_doc = json.loads(plan.read_text(encoding="utf-8"))
            except (ValueError, RecursionError) as exc:
                raise UsageError(f"--plan is not JSON (use `terraform show -json`): {exc}") from exc
            result = check_plan(plan_doc, repo, config)
        else:
            result = check_source(repo, config, files or None)
        check_url = _publish_check(result, sha) if github_check else None
        if gitlab_status:
            _publish_status(result, sha)
    except PosturaNetError as exc:
        raise _fail(exc) from exc
    comment_url = _comment(result, github_comment, check_url) if github_comment else None
    if gitlab_comment:
        comment_url = _comment(result, gitlab_comment, None, gitlab=True) or comment_url

    if output_format is OutputFormat.JSON:
        doc = result.to_dict()
        if check_url is not None:
            doc["check_url"] = check_url
        if comment_url:
            doc["comment_url"] = comment_url
        console.write(json.dumps(doc, indent=2) + "\n")
    else:
        f = _frame(ascii_mode)
        console.write(console.render_gate(result, f.ascii_mode, f.style, width=f.width))
    raise typer.Exit(_GATE_EXIT[result.status])


@hook_app.command("claude-code", epilog=_examples(
    ("/plugin install posturanet@posturanet", "in Claude Code: installs this hook for you"),
))  # fmt: skip
def hook_claude_code(repo: RepoOpt = Path(".")) -> None:
    """Claude Code hook: check edited IaC against the contracts, and ask before destroy commands.

    Reads the hook event from stdin. After an edit (PostToolUse), on BLOCK it tells Claude why
    so it can fix its own change. Before a shell command (PreToolUse on Bash) that destroys
    infrastructure or data, it asks the user to approve.
    Never fails the session on its own errors.
    """
    from posturanet.hooks import claude_code

    console.write(claude_code(sys.stdin.read(), repo))
    raise typer.Exit(0)


@agent_app.command("fix", epilog=_examples(
    ("posturanet agent fix --log release-bot.jsonl --policy agents/release-bot.yaml", "see what the agent never uses; writes nothing"),  # noqa: E501 (copyable example)
    ("posturanet agent fix --log release-bot.jsonl --policy agents/release-bot.yaml --write", "edit the policy and draft the contract, for a PR"),  # noqa: E501 (copyable example)
))  # fmt: skip
def agent_fix(
    log: Annotated[
        list[Path], typer.Option(help="agent-flight-recorder log. Repeat it for older logs.")
    ],
    policy: Annotated[Path, typer.Option(help="The agent's policy file, relative to the repo.")],
    pubkey: Annotated[
        Path | None, typer.Option(help="Public key: every entry must be signed with it.")
    ] = None,
    mcp_config: Annotated[
        Path | None,
        typer.Option(help="MCP config in the repo to narrow too, such as .mcp.json."),
    ] = None,
    approve_writes: Annotated[
        bool,
        typer.Option(
            "--approve-writes",
            help="Also ask a person before each call of a used tool that changes something.",
        ),
    ] = False,
    write: Annotated[bool, typer.Option("--write", help="Write the change to the repo.")] = False,
    open_pr: Annotated[
        bool, typer.Option("--open-pr", help="Open a pull request with the change.")
    ] = False,
    repo: RepoOpt = Path("."),
    output_format: FormatOpt = OutputFormat.TEXT,
    ascii_mode: AsciiOpt = False,
) -> None:
    """Deny the MCP tools an agent was offered and never called, from its recorded sessions."""
    import difflib

    from posturanet import agentfix, pipeline

    try:
        fix = agentfix.plan(repo, log, policy, pubkey, mcp_config, approve_writes)
        pushed = None
        if open_pr and agentfix.edits(fix):
            config, _ = load_config(repo)
            pushed = agentfix.open_pr(
                fix,
                repo,
                pipeline._forge(config, pipeline.Context()),
                base=pipeline._base(config),
                labels=config.delivery.labels,
                max_open=config.delivery.max_open_prs,
            )
        written = agentfix.write(fix) if write else []
    except PosturaNetError as exc:
        _agent_stop(exc)
    paths = [p.relative_to(repo.resolve()).as_posix() for p in written]
    if output_format is OutputFormat.JSON:
        found = [c.model_dump(by_alias=True, mode="json") for _, c, _ in fix.contracts]
        doc = {
            "contracts": found,
            "policy_changes": fix.after != fix.before,
            "mcp_config_changes": bool(fix.mcp and fix.mcp[1] != fix.mcp[2]),
            "needs_approval": fix.approves,
            "notes": fix.notes,
            "written": paths,
            "pr_url": pushed.url if pushed else None,
        }
        console.write(json.dumps(doc, indent=2) + "\n")
        raise typer.Exit(0)
    fr = _frame(ascii_mode)
    lines = fr.open(console.header("agent fix", fix.contracts[0][1].agent, fr.style))
    for _, c, _ in fix.contracts:
        signed = "signed" if c.signed else "not checked for signatures"
        rows = [f"evidence  {c.days} days, {c.sessions} sessions, {signed}"]
        for label, tools in (
            ("keeps", c.must_allow),
            ("review", c.needs_review),
            ("removes", c.must_remove),
        ):
            rows.append(f"{label:<9} {', '.join(t.tool for t in tools) or 'nothing'}")
        lines += fr.box(f"{c.server} · confidence {c.confidence.value}", rows)
    diff: list[str] = []
    for name, old, new in (
        (policy, fix.before, fix.after),
        *([(mcp_config, *fix.mcp[1:])] if mcp_config and fix.mcp else []),
    ):
        # added lines only: a removed one can hold the credential the fix takes out
        both = difflib.unified_diff(old.splitlines(), new.splitlines(), lineterm="", n=0)
        if added := [d for d in both if d[:1] == "+"][1:]:
            lines += fr.box(name.as_posix(), added)
            diff += added
    if fix.notes:
        lines += fr.box("For a person to check", fix.notes)
    if pushed:
        lines += [fr.step(f"Pull request {pushed.action}: {pushed.url}", info=True)]
    lines += [fr.step(f"Wrote {p}", info=True) for p in paths]
    note = "A tool used less often than this window shows would be refused, with the reason."
    end = "Nothing to remove." if not diff else note
    done = write or pushed or not diff
    lines += fr.close(end if done else f"{end} Add --write or --open-pr to make the change.")
    _framed(fr, lines)


@agent_app.command("verify", epilog=_examples(
    ("posturanet agent verify --log new.jsonl --policy agents/release-bot.yaml", "after merging the fix and recording new sessions"),  # noqa: E501 (copyable example)
))  # fmt: skip
def agent_verify(
    log: Annotated[list[Path], typer.Option(help="Log recorded after the fix. Repeatable.")],
    policy: Annotated[Path, typer.Option(help="The agent's policy file, relative to the repo.")],
    pubkey: Annotated[
        Path | None, typer.Option(help="Public key: every entry must be signed with it.")
    ] = None,
    open_pr: Annotated[
        bool,
        typer.Option("--open-pr", help="On FAIL, open a draft pull request that undoes that part."),
    ] = False,
    repo: RepoOpt = Path("."),
    output_format: FormatOpt = OutputFormat.TEXT,
) -> None:
    """Check that the fix refuses nothing the agent needs. Exit 0 PASS, 5 FAIL, 3 UNKNOWN."""
    from posturanet import agentfix, pipeline

    try:
        result = agentfix.verify(repo, log, policy, pubkey)
        pushed = None
        if open_pr and result.refused:
            config, _ = load_config(repo)
            pushed = agentfix.open_undo_pr(
                repo,
                policy,
                result,
                pipeline._forge(config, pipeline.Context()),
                base=pipeline._base(config),
                labels=config.delivery.labels,
            )
    except PosturaNetError as exc:
        _agent_stop(exc)
    if output_format is OutputFormat.JSON:
        doc = {
            "status": result.status,
            "reasons": result.reasons,
            "pr_url": pushed.url if pushed else None,
        }
        console.write(json.dumps(doc, indent=2) + "\n")
    else:
        done = [f"pull request {pushed.action}: {pushed.url}"] if pushed else []
        console.write("\n  ".join([result.status, *result.reasons, *done]) + "\n")
    raise typer.Exit({"PASS": 0, "FAIL": 5, "UNKNOWN": 3}[result.status])


def _agent_stop(exc: PosturaNetError) -> NoReturn:
    steps = "".join(f"\n  next: {s}" for s in getattr(exc, "next_steps", []))
    typer.echo(f"UNKNOWN: {exc}. Nothing was changed.{steps}", err=True)
    raise typer.Exit(exc.exit_code) from exc


def _fix_rows() -> list[dict[str, str]]:
    from posturanet.configfix import catalog
    from posturanet.ingest.controls import _control_map

    rows = [
        {
            "control": control,
            "kind": "evidence",
            "resource_type": "aws_security_group",
            "change": "replace open ingress with the sources seen in flow logs",
        }
        for control, ftype in _control_map().items()
        if ftype.value == "sg_ingress" and control != "EC2.2"
    ]
    rows += [
        {
            "control": f.control,
            "kind": "config",
            "resource_type": f.resource_type,
            "change": f.change_summary,
        }
        for f in catalog()
    ]
    return rows


@fixes_app.command("list", epilog=_examples(
    ("posturanet fixes list", "every control PosturaNet fixes"),
    ("posturanet fixes list --service rds", "one service"),
    ("posturanet fixes list --format json", "for scripts"),
))  # fmt: skip
def fixes_list(
    service: Annotated[
        str | None, typer.Option(help="Only this service, e.g. rds or dynamodb.")
    ] = None,
    output_format: FormatOpt = OutputFormat.TEXT,
) -> None:
    """Every control PosturaNet can turn into a PR, and what it changes."""
    rows = _fix_rows()
    if service:
        rows = [r for r in rows if r["control"].split(".")[0].lower() == service.lower()]
    if output_format is OutputFormat.JSON:
        console.write(json.dumps(rows, indent=2) + "\n")
        raise typer.Exit(0)
    controls = {r["control"] for r in rows}
    f = _frame()
    lines = f.open(console.header("fixes list", service or "", f.style))
    lines += [f.step(f"{len(controls)} controls · {len(rows)} fixes", info=True), f.bar()]
    table = [f.style("bold", f"{'control':<18} {'kind':<9} {'resource':<40} change")]
    table += [
        f"{r['control']:<18} {r['kind']:<9} {r['resource_type']:<40} {r['change']}" for r in rows
    ]
    lines += f.box("Fixes", table)
    lines += f.close("Details: posturanet fixes show <control>")
    _framed(f, lines)


@fixes_app.command("show", epilog=_examples(
    ("posturanet fixes show RDS.8", "what the fix changes, when, and its risk"),
    ("posturanet fixes show EC2.19", "an evidence fix (security groups)"),
))  # fmt: skip
def fixes_show(
    control: Annotated[str, typer.Argument(help="Security Hub control id, e.g. RDS.8.")],
    output_format: FormatOpt = OutputFormat.TEXT,
) -> None:
    """What PosturaNet changes for one control, and why it's safe to review."""
    from posturanet.configfix import fixes_for

    found = fixes_for(control)
    if not found:
        sg = [r for r in _fix_rows() if r["control"] == control]
        if sg:
            fr = _frame()
            rows = [
                "resource  aws_security_group",
                "change    replaces open ingress with the sources seen in VPC flow logs",
                "needs     flow-log evidence and a behavior contract",
            ]
            lines = fr.open(console.header("fixes show", control, fr.style))
            lines += fr.box(f"{control} · evidence fix", rows)
            lines += fr.close("Fix one: posturanet fix <finding.json> --dry-run")
            _framed(fr, lines)
            raise typer.Exit(0)
        steps = runbook_for(control)
        if steps:
            fr = _frame()
            lines = fr.open(console.header("fixes show", control, fr.style))
            lines += [fr.step("Not a Terraform change: a person does these steps", info=True)]
            lines += [fr.bar()]
            lines += fr.box(f"{control} · runbook", [f"{i}. {t}" for i, t in enumerate(steps, 1)])
            lines += fr.close("Then re-run your scanner; the finding should pass.")
            _framed(fr, lines)
            raise typer.Exit(0)
        typer.echo(f"error: PosturaNet has no fix for {control} yet", err=True)
        raise typer.Exit(2)
    if output_format is OutputFormat.JSON:
        console.write(json.dumps([f.model_dump(by_alias=True) for f in found], indent=2) + "\n")
        raise typer.Exit(0)
    fr = _frame()
    lines = fr.open(console.header("fixes show", control, fr.style))
    for f in found:
        rows = [f"resource  {f.resource_type}"]
        if f.scope == "account":
            rows.append("scope     account (the one resource of this type in state)")
        rows += [f"change    {c.describe()}" for c in f.changes]
        rows += [
            f"when      {c.path} is " + ", ".join("absent" if v is None else v for v in c.in_)
            for c in f.when
        ]
        risk = fr.style("warning", f.risk) if f.risk == "medium" else f.risk
        rows += [f"why       {f.why}", f"risk      {risk}"]
        if f.note:
            rows.append(f"note      {f.note}")
        lines += fr.box(f"{f.control} · {f.title}", rows)
    lines += fr.close("Fix one: posturanet fix <finding.json> --dry-run")
    _framed(fr, lines)


FindingsFileArg = Annotated[
    list[Path],
    typer.Argument(
        help="One or more finding files: Security Hub ASFF, OCSF (Prowler), Checkov, Trivy, "
        "Wiz, Orca or Prisma Cloud JSON. A problem reported in more than one file is listed once."
    ),
]


@dataclass
class _Row:
    file: FindingsFile
    entry: Entry
    result: tuple[str, str | None]
    also: list[str] = field(default_factory=list)  # other scanners that reported the same issue


def _read_merged(paths: list[Path], exceptions: Path) -> list[_Row]:
    """Every finding in every file; a problem several scanners report is kept once (FR-28)."""
    from posturanet.ingest import issue_of, read_findings

    try:
        rules = load_config(Path("."))[0].detectors.rules()  # FR-4d vendor rule mappings
        files = [read_findings(p, rules) for p in paths]
        accepted: list[AcceptedRisk] = load_exceptions(exceptions)
    except PosturaNetError as exc:
        raise _fail(exc) from exc
    today = datetime.now(UTC).date()
    rows: list[_Row] = []
    first: dict[tuple[str, str, str], _Row] = {}
    for found in files:
        for e in found.entries:
            row = _Row(found, e, outcome(e, accepted, today))
            if e.finding is not None and row.result[0] != "passed":
                key = issue_of(e.finding)
                if key in first:
                    first[key].also.append(e.finding.source)
                    continue
                first[key] = row
            rows.append(row)
    return rows


@findings_app.command("list", epilog=_examples(
    ("posturanet findings list scan.json", "the findings PosturaNet can fix"),
    ("posturanet findings list scan.json --all", "every finding, and why the rest can't be fixed yet"),  # noqa: E501 (copyable example)
    ("posturanet findings list securityhub.json prowler.ocsf.json", "several scanners; each problem once"),  # noqa: E501 (copyable example)
    ("posturanet findings list plans.json --all", "Security Hub remediation plans"),
))  # fmt: skip
def findings_list(
    paths: FindingsFileArg,
    show_all: Annotated[
        bool, typer.Option("--all", help="Also show findings PosturaNet can't fix, and why.")
    ] = False,
    output_format: FormatOpt = OutputFormat.TEXT,
    exceptions: ExceptionsOpt = EXCEPTIONS_FILE,
) -> None:
    """The findings in one or more files, and how each one ends: a fix, a runbook or an
    accepted risk."""
    merged = _read_merged(paths, exceptions)
    many = len(paths) > 1
    shown = merged if show_all else [r for r in merged if r.entry.fixable]
    rows = [_finding_row(r, many) for r in shown]
    if output_format is OutputFormat.JSON:
        console.write(json.dumps(rows, indent=2) + "\n")
        raise typer.Exit(0)
    f = _frame()
    names = [p.name for p in paths]  # with several files, `#` is file number:index
    lines = f.open(console.header("findings list", ", ".join(names), f.style))
    counts = Counter(r.result[0] for r in merged)
    total = len(merged) - counts["passed"]  # coverage counts failed findings only
    covered = total - counts["none"]
    formats = " + ".join(dict.fromkeys(r.file.format.upper() for r in merged)) or "-"
    summary = (
        f"{formats} · {total} failed · {counts['fix']} fix · "
        f"{counts['runbook']} runbook · {counts['exception']} accepted · "
        f"coverage {covered}/{total}" + (f" ({100 * covered // total}%)" if total else "")
    )
    lines += [f.step(summary, info=True, token="success" if covered else "muted")]
    dupes = sum(len(r.also) for r in merged)
    if dupes:
        lines += [f.step(f"{dupes} reported by more than one scanner, listed once", info=True)]
    lines += [f.bar()]
    if rows:
        head = f"{'#':>4}  {'outcome':<10} {'control':<14} {'fix':<20} {'severity':<9} resource"
        table = [f.style("bold", head)]
        for r in rows:
            resource = r["resource"] or "-"
            index = f"{names.index(str(r['file'])) + 1}:{r['index']}" if many else r["index"]
            line = (
                f"{index:>4}  {r['outcome']:<10} {r['control']:<14} {r['fix']:<20} "
                f"{r['severity']:<9} {resource}"
            )
            notes = "; ".join(str(n) for n in (r["reason"], r.get("also")) if n)
            if notes:
                line += f.style("muted", f"  ({notes})")
            table.append(line)
        lines += f.box("Findings", table)
    if any(r.entry.fixable for r in merged):
        args = " ".join(str(p) for p in paths)
        lines += f.close(f"Next: posturanet findings split {args} --out findings/")
    elif show_all:
        lines += f.close("Nothing PosturaNet can fix in this file yet.")
    else:
        lines += f.close("Nothing to fix here. See every finding with --all.")
    _framed(f, lines)


@findings_app.command("split", epilog=_examples(
    ("posturanet findings split scan.json --out findings/", "one file per fixable finding"),
    ("posturanet findings split securityhub.json prowler.ocsf.json --out findings/", "one file per problem"),  # noqa: E501 (copyable example)
))  # fmt: skip
def findings_split(
    paths: FindingsFileArg,
    out: Annotated[Path, typer.Option("--out", help="Folder for one file per finding.")] = Path(
        "findings"
    ),
    exceptions: ExceptionsOpt = EXCEPTIONS_FILE,
) -> None:
    """Write each problem PosturaNet can fix to its own file, ready for `posturanet fix`."""
    from posturanet.ingest import document_for

    merged = _read_merged(paths, exceptions)
    fixable = [r for r in merged if r.entry.fixable]
    to_fix = [r for r in fixable if r.result[0] == "fix"]
    skipped = len(fixable) - len(to_fix)
    names = ", ".join(p.name for p in paths)
    if not to_fix:
        console.write(f"{names}: no failed findings PosturaNet can fix; nothing written\n")
        raise typer.Exit(0)
    out.mkdir(parents=True, exist_ok=True)
    used: set[str] = set()
    written: list[Path] = []
    for r in to_fix:
        e = r.entry
        if e.finding is None:
            continue
        stem = re.sub(r"[^A-Za-z0-9._-]+", "_", f"{e.finding.control_id}-{e.finding.resource.id}")
        name, n = stem, 2
        while name in used:
            name, n = f"{stem}-{n}", n + 1
        used.add(name)
        doc = document_for(e.item, r.file.format)
        target = out / f"{name}.json"
        target.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8", newline="\n")
        written.append(target)
    f = _frame()
    lines = f.open(console.header("findings split", names, f.style))
    lines += [f.step(f"Read {len(fixable)} findings PosturaNet can fix"), f.bar()]
    dupes = sum(len(r.also) for r in to_fix)
    if dupes:
        lines += [f.step(f"Merged {dupes} reported by more than one scanner", info=True), f.bar()]
    if skipped:
        lines += [f.step(f"Skipped {skipped} accepted in {exceptions.as_posix()}", info=True)]
        lines += [f.bar()]
    lines += f.box(
        f"Wrote {len(written)} files to {out.as_posix()}", [p.as_posix() for p in written]
    )
    lines += f.close(f"Next: posturanet fix {written[0].as_posix()} --dry-run")
    _framed(f, lines)


@findings_app.command("pull-plans", epilog=_examples(
    ("posturanet findings pull-plans --out plans.json --region us-east-1", "read-only; uses your AWS credentials"),  # noqa: E501 (copyable example)
    ("posturanet findings pull-plans --priority Critical --max 10", "only the most urgent"),
))  # fmt: skip
def findings_pull_plans(
    out: Annotated[Path, typer.Option("--out", help="File to write the plans to.")] = Path(
        "plans.json"
    ),
    repo: RepoOpt = Path("."),
    region: Annotated[str | None, typer.Option(help="AWS Region (default: config).")] = None,
    max_plans: Annotated[int, typer.Option("--max", min=1, max=500, help="Most plans.")] = 25,
    priority: Annotated[
        str | None, typer.Option(help="Only this priority: Critical, High, Medium or Low.")
    ] = None,
) -> None:
    """Read Security Hub remediation plans (read-only) into a file for `findings list|split`."""
    from datetime import UTC, datetime

    from posturanet.aws.remediation_plans import PRIORITIES, pull_plans
    from posturanet.aws.session import boto3_factory

    try:
        if priority is not None and priority not in PRIORITIES:
            raise UsageError(f"--priority must be one of {', '.join(PRIORITIES)}")
        config, _ = load_config(repo)
        client = boto3_factory(config.aws, region)("securityhub")
        doc = pull_plans(
            client,
            now=datetime.now(UTC),
            region=region or config.aws.region,
            max_plans=max_plans,
            priority=priority,
        )
    except PosturaNetError as exc:
        if isinstance(exc, StageStop):
            detail = [f"  why: {exc.why}"] if exc.why else []
            detail += [f"  -> {step}" for step in exc.next_steps]
            if detail:
                typer.echo("\n".join(detail), err=True)
        raise _fail(exc) from exc
    out.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8", newline="\n")
    n = len(doc["Plans"])
    f = _frame()
    lines = f.open(console.header("findings pull-plans", doc.get("Region") or "", f.style))
    lines += [
        f.step("Read Security Hub remediation plans (read-only)"),
        f.step(f"Wrote {n} remediation plan{'s' if n != 1 else ''} to {out}", token="success"),
        f.bar(),
    ]
    lines += f.close(f"Next: posturanet findings list {out} --all")
    _framed(f, lines)


def _finding_row(r: _Row, many: bool) -> dict[str, object]:
    e, f = r.entry, r.entry.finding
    kind, note = r.result
    if kind == "none" and not note:
        note = e.reason or (None if e.fixable else "no fix for this control yet")
    row: dict[str, object] = {
        "index": e.index,
        "outcome": kind,
        "finding_id": f.finding_id if f else None,
        "control": e.control_id or "-",
        "fix": f.fix_type.value if f else "-",
        "severity": f.severity.value if f else "-",
        "resource": f.resource.id if f else None,
        "reason": note,
    }
    if many:
        row["file"] = r.file.path.name
    if r.also:
        row["also"] = "also " + ", ".join(sorted(set(r.also)))
    return row


@app.command(epilog=_examples(
    ("posturanet verify owner/repo#123 --repo infra/", "after merge: did the fix hold?"),
    ("posturanet verify owner/repo#123 --repo infra/ --open-pr", "also open a revert PR if it regressed"),  # noqa: E501 (copyable example)
))  # fmt: skip
def verify(
    pr: Annotated[
        str,
        typer.Argument(
            help="Fix PR: URL, owner/repo#123 (GitLab: group/project!123), or a number."
        ),
    ],
    open_pr: Annotated[
        bool, typer.Option("--open-pr", help="Open a revert PR if the fix regressed.")
    ] = False,
    offline: Annotated[
        bool, typer.Option("--offline", help="No AWS calls; needs --state and --rejects-file.")
    ] = False,
    repo: RepoOpt = Path("."),
    state: StateOpt = None,
    rejects_file: Annotated[
        Path | None,
        typer.Option("--rejects-file", help="Exported flow-log REJECT records (JSON)."),
    ] = None,
    applied_at: Annotated[
        str | None, typer.Option(help="When the fix was applied (ISO 8601); default: merge time.")
    ] = None,
    window: Annotated[
        str | None, typer.Option(help="Watch window, e.g. 72h. Default: the PR's own.")
    ] = None,
    output_format: FormatOpt = OutputFormat.TEXT,
    ascii_mode: AsciiOpt = False,
) -> None:
    """After merge: check the fix applied, the finding passes and nothing it kept got blocked."""
    from datetime import UTC, datetime

    from posturanet.verify import VerifyContext, run_verify
    from posturanet.verify.signals import RejectFile

    try:
        if not repo.is_dir():
            raise UsageError(f"--repo is not a directory: {repo}")
        if rejects_file is not None and not rejects_file.is_file():
            raise UsageError(f"--rejects-file not found: {rejects_file}")
        hours = None
        if window is not None:
            m = re.fullmatch(r"(\d+)h?", window.strip())
            if not m or not 0 <= int(m.group(1)) <= 24 * 30:
                raise UsageError(f"--window must look like 72h (0-720 hours), got {window!r}")
            hours = int(m.group(1))
        applied = None
        if applied_at is not None:
            try:
                applied = datetime.fromisoformat(applied_at.replace("Z", "+00:00"))
            except ValueError as exc:
                raise UsageError(f"--applied-at is not ISO 8601: {applied_at!r}") from exc
            if applied.tzinfo is None:
                applied = applied.replace(tzinfo=UTC)
        config, _ = load_config(repo)
        ctx = VerifyContext(
            state_path=state,
            rejects=RejectFile(rejects_file) if rejects_file else None,
            applied_at=applied,
            watch_hours=hours,
            open_pr=open_pr,
        )
        if not offline:
            from posturanet.aws.session import boto3_factory

            ctx.aws = boto3_factory(config.aws)
        record = run_verify(pr, repo, config, ctx)
    except PosturaNetError as exc:
        raise _fail(exc) from exc
    share = config.outcome_share
    if share.enabled and share.endpoint:  # FR-45a: opt-in, best-effort, exit code unchanged
        from posturanet.outcome_share import share as send_share

        warning = send_share(record, share.endpoint)
        if warning:
            typer.echo(f"warning: {warning}", err=True)
    _emit(record, output_format, ascii_mode)


@outcomes_app.command("preview", epilog=_examples(
    ("posturanet verify owner/repo#123 --repo infra/ --format json > run.json", "save a verify run"),  # noqa: E501 (copyable example)
    ("posturanet outcomes preview run.json", "exactly what outcome_share.enabled would send"),
))  # fmt: skip
def outcomes_preview(
    runs: Annotated[
        list[Path], typer.Argument(help="Verify run records (`posturanet verify --format json`).")
    ],
) -> None:
    """Print the outcome-share records these verify runs would send. Sends nothing."""
    from pydantic import ValidationError

    from posturanet.outcome_share import record_for

    for path in runs:
        try:
            run = RunRecord.model_validate_json(path.read_text(encoding="utf-8"))
        except (OSError, ValidationError) as exc:
            raise _fail(UsageError(f"{path}: not a PosturaNet run record: {exc}")) from exc
        rec, why = record_for(run)
        if rec is None:
            typer.echo(f"{path.name}: nothing would be sent: {why}", err=True)
        else:
            console.write(rec.model_dump_json() + "\n")


@app.command(epilog=_examples(
    ("posturanet init --s3-bucket tf-state --s3-bucket access-logs > policy.json",
     "save the policy, object reads limited to those buckets; attach it to PosturaNet's role"),
    ("posturanet init --changeset-preview > preview.json",
     "opt-in only: the policy for the separate change-set preview role"),
))  # fmt: skip
def init(
    changeset_preview: Annotated[
        bool,
        typer.Option(
            "--changeset-preview",
            help="Print the opt-in change-set preview policy (separate role) instead.",
        ),
    ] = False,
    s3_bucket: Annotated[
        list[str] | None,
        typer.Option(
            "--s3-bucket",
            help="A bucket PosturaNet may read objects from (Terraform state, Athena results, "
            "access logs). Repeat for each. Without it, object reads cover every bucket.",
        ),
    ] = None,
) -> None:
    """Print the read-only IAM policy for PosturaNet's role. Writes nothing."""
    _banner(sys.stderr)  # stderr, so `posturanet init > policy.json` stays clean JSON
    if not changeset_preview and not s3_bucket:
        typer.echo(
            "warning: s3:GetObject is on every bucket; pass --s3-bucket for the state, "
            "Athena results and access-log buckets to limit it",
            err=True,
        )
    policy = changeset_policy() if changeset_preview else iam_policy(s3_bucket or ())
    console.write(json.dumps(policy, indent=2) + "\n")


@app.command(epilog=_examples(
    ("pip install \"posturanet[mcp]\"", "once, on the machine the agent runs on"),
    ("posturanet connect cursor --write", "add the MCP server and rule to your repo"),
))  # fmt: skip
def mcp() -> None:
    """Run the read-only MCP server over stdio."""
    try:
        from posturanet.mcp.server import serve
    except ImportError as exc:
        typer.echo("error: install the MCP extra: pip install 'posturanet[mcp]'", err=True)
        raise typer.Exit(2) from exc
    serve()


@app.command(epilog=_examples(
    ("posturanet connect", "every scanner, agent and CI PosturaNet works with"),
    ("posturanet connect prowler", "how to feed Prowler's findings in"),
    ("posturanet connect cursor --write --repo .", "add the MCP server and rule to this repo"),
    ("posturanet connect github --write --repo .", "add the PR check workflow"),
))  # fmt: skip
def connect(
    target: Annotated[
        str | None, typer.Argument(help="A scanner, agent or CI name; omit to list them all.")
    ] = None,
    write: Annotated[
        bool,
        typer.Option("--write", help="Copy the agent or CI files into --repo (never overwrites)."),
    ] = False,
    repo: RepoOpt = Path("."),
    ascii_mode: AsciiOpt = False,
) -> None:
    """Connect your scanner, coding agent or CI to PosturaNet."""
    from posturanet.connect import BY_NAME, TARGETS
    from posturanet.connect import write as write_files

    f = _frame(ascii_mode)
    if target is None:
        lines = f.open(console.header("connect", "", f.style))
        width = max(len(t.name) for t in TARGETS)
        for kind, title in (("scanner", "Scanners"), ("agent", "Coding agents"), ("ci", "CI")):
            rows = [
                f"{f.style('accent', t.name.ljust(width))}  {t.summary}"
                for t in TARGETS
                if t.kind == kind
            ]
            lines += f.box(title, rows)
        lines += f.close("Next: posturanet connect <name>")
        _framed(f, lines)
        raise typer.Exit(0)
    t = BY_NAME.get(target.lower())
    if t is None:
        typer.echo(f"error: unknown target {target!r}; one of: {', '.join(BY_NAME)}", err=True)
        raise typer.Exit(2)
    lines = f.open(console.header("connect", t.name, f.style))
    lines += [f.step(t.summary, info=True), f.bar()]
    lines += f.box("Steps", [f"{i}. {s}" for i, s in enumerate(t.steps, 1)])
    if write:
        if not t.files:
            typer.echo(f"error: {t.name} has no files to write; follow the steps", err=True)
            raise typer.Exit(2)
        if not repo.is_dir():
            raise _fail(UsageError(f"--repo not found: {repo}"))
        results = write_files(t, repo)
        lines += f.box(f"Files in {repo.as_posix()}", [f"{d}  {how}" for d, how in results])
        lines += f.close("Done. Review the files, then commit them.")
    elif t.files:
        lines += f.box("Files --write adds", [dest for _, dest in t.files])
        lines += f.close(f"Next: posturanet connect {t.name} --write --repo .")
    else:
        lines += f.close("Done.")
    _framed(f, lines)


def _load_plugins() -> None:
    """Pro and other plugins add commands through the `posturanet.plugins` entry point: a
    callable taking `{"root": app, "contract": contract_app}`. Core never imports them, and a
    plugin that fails to load only warns: every free feature keeps working (FR-43)."""
    from importlib.metadata import entry_points

    for ep in sorted(entry_points(group="posturanet.plugins"), key=lambda e: e.name):
        try:
            ep.load()({"root": app, "contract": contract_app})
        except Exception as exc:  # noqa: BLE001 (a broken plugin must not break core)
            typer.echo(f"warning: plugin {ep.name!r} not loaded: {exc}", err=True)
    _add_pro_hints()


# PosturaNet Pro commands. Without Pro, each name answers with where it comes from instead of
# "No such command". Hidden, so free --help is unchanged; Pro's real command wins when loaded.
PRO_COMMANDS = {
    "root": ("gate", "dispatch", "evidence", "triggers", "notify", "license"),
    "contract": ("refresh", "live"),
}
PRO_URL = "https://posturanet.com/pricing/"


def _command_names(t: typer.Typer) -> set[str]:
    names = {
        c.name or (c.callback.__name__.replace("_", "-") if c.callback else "")
        for c in t.registered_commands
    }
    return names | {g.name for g in t.registered_groups if g.name}


def _add_pro_hints() -> None:
    for key, target in (("root", app), ("contract", contract_app)):
        have = _command_names(target)
        prefix = "" if key == "root" else "contract "
        for name in PRO_COMMANDS[key]:
            if name in have:
                continue

            def hint(ctx: typer.Context, _cmd: str = prefix + name) -> None:
                typer.echo(
                    f"`posturanet {_cmd}` is part of PosturaNet Pro, which isn't installed. "
                    f"Every free command works without it. See {PRO_URL}",
                    err=True,
                )
                raise typer.Exit(6)

            target.command(
                name,
                hidden=True,
                add_help_option=False,
                context_settings={"allow_extra_args": True, "ignore_unknown_options": True},
            )(hint)


def main() -> None:
    _load_plugins()
    app()
