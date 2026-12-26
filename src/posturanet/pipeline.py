"""The `fix` pipeline: ingest → locate → evidence → contract → fix → validate → deliver.

Modes:
- `dry-run`: no AWS, GitHub or terraform plan, writes nothing. Evidence comes only from
  `--evidence-file`; without it the run ends after locate.
- `check`: everything except opening the PR. Writes the draft contract into the repo.
- `open-pr`: `check`, then opens or updates the PR when every required check passes.

Every outcome, including a stop, becomes a RunRecord. Rendering is left to `output/`.
"""

from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Literal

from posturanet import __version__, cdk, cfn, iamfix, pulumi, s3fix
from posturanet.aws.changeset import ChangeSetClient
from posturanet.aws.session import ClientFactory
from posturanet.configfix import edit_resource, fixes_for
from posturanet.configfix import pr as config_pr
from posturanet.configfix.pr import ConfigProposal
from posturanet.configfix.validate import validate_config_fix
from posturanet.contracts import (
    build_contract,
    contract_path,
    dump_contract,
    load_contract,
    merge_human_fields,
    place,
    write_contract,
)
from posturanet.deliver import GitHub, deliver, idempotency_key
from posturanet.deliver.github import PullRequest, push_pr
from posturanet.deliver.gitlab import DEFAULT_URL, GitLab
from posturanet.deliver.idempotency import issue
from posturanet.errors import StageStop
from posturanet.evidence import FlowSource, LogsInsightsSource, collect
from posturanet.evidence.confidence import at_least
from posturanet.evidence.periodicity import describe
from posturanet.iamfix import contract as iamcontract
from posturanet.iamfix import pr as iampr
from posturanet.iamfix.doc import PolicyDoc
from posturanet.iamfix.evidence import (
    CloudTrailLake,
    FileIamSource,
    IamSource,
    LiveIamSource,
    with_history,
)
from posturanet.iamfix.evidence import usage as iam_usage
from posturanet.iamfix.shrink import shrink
from posturanet.iamfix.validate import validate_iam_fix
from posturanet.ingest import ingest
from posturanet.ingest.iac import split_template_ref
from posturanet.locate import load_repo_state, locate_match, module_dir, resolve_address
from posturanet.locate.backend import boto3_s3_fetch
from posturanet.locate.codeowners import find_codeowners, owners_for
from posturanet.locate.tfstate import StateMatch
from posturanet.models import (
    Confidence,
    Config,
    Diff,
    Finding,
    FixType,
    Location,
    NetRule,
    Observations,
    ReportStatus,
    RunRecord,
    StageResult,
    StageStatus,
    ValidationReport,
)
from posturanet.models.iam import IamApproval
from posturanet.models.s3 import S3Evidence
from posturanet.proposal import Proposal
from posturanet.s3fix import contract as s3contract
from posturanet.s3fix import pr as s3pr
from posturanet.s3fix.evidence import FileS3Source, LiveS3Source, S3Source, analyze
from posturanet.synth import SecurityGroupSource, make_diff, synthesize
from posturanet.synth.rule_resources import SeparateRules, read_group
from posturanet.synth.sg_rules import has_non_cidr_sources, is_internal, rules_from_state
from posturanet.validate import SubprocessTerraform, TerraformRunner, ValidationInputs, validate

Clock = Callable[[], datetime]
Mode = Literal["dry-run", "check", "open-pr"]

STAGES = ("ingest", "locate", "evidence", "contract", "fix", "validate", "deliver")
_MAX_DETAIL_ROWS = 8


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _check_freeze(config: Config, ctx: Context) -> None:
    """Stop an --open-pr run before it writes anything while a freeze window is on (FR-26).
    Revert PRs from `verify` don't come through here: they restore what worked."""
    now = ctx.clock()
    for w in config.delivery.freeze_windows:
        if w.start <= now < w.end:
            raise StageStop(
                "deliver",
                f"change freeze until {w.end.astimezone(UTC):%Y-%m-%dT%H:%MZ}"
                + (f" ({w.reason})" if w.reason else ""),
                [
                    "re-run after the freeze ends to open the PR",
                    "or remove the window from delivery.freeze_windows",
                ],
            )


@dataclass
class Context:
    mode: Mode = "dry-run"
    clock: Clock = _utcnow
    state_path: Path | None = None
    evidence: FlowSource | None = None
    aws: ClientFactory | None = None
    changeset: ChangeSetClient | None = None  # opt-in only (cloudformation.changeset_preview)
    terraform: TerraformRunner | None = None
    cdk: cdk.CdkRunner | None = None
    github: GitHub | GitLab | None = None  # the fix-PR forge, GitLab too (FR-27)
    window_days: int | None = None
    stop_after: Literal["contract"] | None = None
    approval: IamApproval | None = None  # approved at the terminal (IAM fixes)
    preview: bool = False  # show the fix only: write no contract, open no PR
    command: str = "fix"
    env: dict[str, str] = field(default_factory=lambda: dict(os.environ))


def run_fix(target: str, repo: Path, config: Config, ctx: Context | None = None) -> RunRecord:
    return run_fix_full(target, repo, config, ctx)[0]


def run_fix_full(
    target: str, repo: Path, config: Config, ctx: Context | None = None
) -> tuple[RunRecord, Proposal | None]:
    ctx = ctx or Context()
    record = RunRecord(
        agent_version=__version__,
        command=ctx.command,
        target=target,
        mode=ctx.mode,
        started_at=ctx.clock(),
        result="",
    )
    stage = "ingest"
    try:
        return _run(target, repo, config, ctx, record)
    except StageStop as stop:
        stage = stop.stage or stage
        if stage not in {s.name for s in record.stages}:
            record.stages.append(
                StageResult(
                    name=stage,
                    status=StageStatus.UNKNOWN if stop.unknown else StageStatus.FAIL,
                    summary=stop.reason,
                )
            )
        _skip_rest(record, after=stage, summary="not run")
        record.result = "STOPPED"
        if stop.exit_code == 4:
            record.result_detail = "validation FAIL · no PR opened"
        else:
            record.result_detail = f"{stage} stopped · no PR opened"
        record.why = stop.why or stop.reason
        record.next_steps = stop.next_steps
        record.exit_code = stop.exit_code
        return record, None


def _run(
    target: str, repo: Path, config: Config, ctx: Context, record: RunRecord
) -> tuple[RunRecord, Proposal | None]:
    if ctx.mode == "open-pr":
        _check_freeze(config, ctx)
    # --- ingest
    finding = ingest(target, config.detectors.rules())
    record.finding = finding
    if cdk.is_cdk(repo, config):
        return _run_cfn_dispatch(finding, repo, config, ctx, record, iac="cdk")
    if pulumi.is_pulumi(repo, config):
        return _run_cfn_dispatch(finding, repo, config, ctx, record, iac="pulumi")
    if cfn.is_cloudformation(repo, config, ctx.state_path) or split_template_ref(
        finding.resource.address
    ):
        return _run_cfn_dispatch(finding, repo, config, ctx, record, iac="cloudformation")
    if finding.resource.address and finding.fix_type is not FixType.UNSUPPORTED:
        # IaC scanner finding: a Terraform address, resolved to the deployed resource.
        fetch = boto3_s3_fetch(ctx.aws) if ctx.aws is not None else None
        finding = resolve_address(finding, repo, config, ctx.state_path, fetch)
        record.finding = finding
    if finding.fix_type is FixType.CONFIG_ATTRIBUTE:
        record.stages.append(_ingest_stage(finding))
        return _run_config(finding, repo, config, ctx, record)
    if finding.fix_type is FixType.S3_PUBLIC:
        return _run_s3(finding, repo, config, ctx, record)
    if finding.fix_type is FixType.IAM_LEAST_PRIVILEGE:
        return _run_iam(finding, repo, config, ctx, record)
    return _run_sg(finding, repo, config, ctx, record, iac="terraform")


def _run_cfn_dispatch(
    finding: Finding,
    repo: Path,
    config: Config,
    ctx: Context,
    record: RunRecord,
    *,
    iac: Literal["cloudformation", "cdk", "pulumi"],
) -> tuple[RunRecord, Proposal | None]:
    """CloudFormation, SAM, CDK and Pulumi: the same three evidence-backed fix types."""
    if iac == "pulumi" and finding.resource.address:
        raise StageStop(
            "ingest",
            "IaC scanner findings on Pulumi programs are not supported yet",
            ["pass the Security Hub finding, or `CONTROL:resource-id`, instead"],
            unknown=True,
        )
    if iac == "cdk":
        # IaC scanner finding on a synthesized template: stack from the assembly's manifest.
        finding = cdk.resolve_template_ref(finding, repo, config, ctx.state_path, ctx.aws)
        record.finding = finding
        if finding.resource.address and not cdk.split_address(finding.resource.address):
            raise StageStop(
                "ingest",
                f"{finding.resource.address} is a Terraform address, but this repo is a CDK app",
                ["pass the Security Hub finding, or `CONTROL:resource-id`, instead"],
                unknown=True,
            )
    evidence_backed = (FixType.SG_INGRESS, FixType.S3_PUBLIC, FixType.IAM_LEAST_PRIVILEGE)
    if (
        iac == "cloudformation"
        and split_template_ref(finding.resource.address)
        and finding.fix_type in evidence_backed
    ):
        # IaC scanner finding on a template: map it to its stack and the deployed resource.
        finding = cfn.resolve_template_ref(finding, repo, config, ctx.state_path, ctx.aws)
        record.finding = finding
    address = finding.resource.address
    if (
        iac == "cloudformation"
        and address
        and not (cfn.split_address(address) or split_template_ref(address))
    ):
        raise StageStop(
            "ingest",
            f"{address} is a Terraform address, but this repo is CloudFormation",
            ["pass the Security Hub finding, or `CONTROL:resource-id`, instead"],
            unknown=True,
        )
    if finding.fix_type is FixType.S3_PUBLIC:
        return _run_s3(finding, repo, config, ctx, record, iac=iac)
    if finding.fix_type is FixType.IAM_LEAST_PRIVILEGE:
        return _run_iam(finding, repo, config, ctx, record, iac=iac)
    if finding.fix_type is FixType.CONFIG_ATTRIBUTE:
        if iac == "pulumi":
            raise StageStop(
                "ingest",
                f"{finding.control_id} is an attribute fix; those don't edit Pulumi programs yet",
                ["set the value by hand"],
                unknown=True,
            )
        record.stages.append(_ingest_stage(finding))
        return _run_config(finding, repo, config, ctx, record, iac=iac)
    return _run_sg(finding, repo, config, ctx, record, iac=iac)


def _run_sg(
    finding: Finding,
    repo: Path,
    config: Config,
    ctx: Context,
    record: RunRecord,
    *,
    iac: Literal["terraform", "cloudformation", "cdk", "pulumi"],
) -> tuple[RunRecord, Proposal | None]:
    dry = ctx.mode == "dry-run"
    if finding.fix_type is not FixType.SG_INGRESS:
        raise StageStop(
            "ingest",
            f"control {finding.control_id} is not a supported fix type",
            [
                "`posturanet fixes list` shows every control PosturaNet fixes",
            ],
        )
    if finding.control_id == "EC2.2":
        raise StageStop(
            "ingest",
            "EC2.2 (default security group) fixes are not in R1",
            ["remove the default group's rules by hand after moving workloads off it"],
        )
    record.stages.append(_ingest_stage(finding))

    # --- locate
    match: StateMatch | None = None
    res: cfn.CfnResource | None = None
    target: cdk.CdkTarget | None = None
    pul: pulumi.PulumiTarget | None = None
    if iac == "cloudformation":
        loc, res = cfn.locate(finding, repo, config, ctx.state_path, ctx.aws, [cfn.SG_TYPE])
    elif iac == "pulumi":
        loc, pul = pulumi.locate(finding, repo, config, ctx.state_path, [cfn.SG_TYPE])
        res = pul.res
    elif iac == "cdk":
        loc, target = cdk.locate(
            finding, repo, config, ctx.state_path, ctx.aws, [cfn.SG_TYPE], ctx.cdk, dry=dry
        )
        res = target.res
    else:
        s3_fetch = boto3_s3_fetch(ctx.aws) if ctx.aws is not None else None
        loc, match = locate_match(finding, repo, config, ctx.state_path, s3_fetch)
    record.location = loc
    owners = ", ".join(loc.owners) if loc.owners else "no owner found"
    record.stages.append(
        StageResult(
            name="locate",
            status=StageStatus.OK,
            summary=f"{loc.file}:{loc.line} → {loc.address} · {owners}",
            details=loc.reasoning,
        )
    )

    # --- evidence
    source = ctx.evidence
    if source is None and not dry:
        source = _logs_insights(config, ctx)
    if source is None:
        _skip_rest(record, after="locate", summary="dry run: pass --evidence-file to go further")
        record.result = "DRY RUN"
        record.result_detail = "ingest and locate complete · no AWS calls, no changes"
        record.unknowns = [_drift_unknown(loc.address)] if loc.drift is None else []
        if not loc.owners:
            record.unknowns.append("owner: no CODEOWNERS rule matches the file")
        record.next_steps = [
            "re-run with --evidence-file <flows.json> to see the proposed fix offline",
            "or drop --dry-run to read flow logs with the read-only role",
        ]
        return record, None

    window = ctx.window_days or config.evidence.window_days
    obs = collect(source, finding.resource.id, loc.address, now=ctx.clock(), window_days=window)
    record.observations = obs
    if obs.confidence is Confidence.NONE:
        raise StageStop(
            "evidence",
            f"no flow logs found for {len(obs.enis)} ENIs on this security group · confidence none"
            if obs.enis
            else "no network interfaces use this security group · confidence none",
            [
                "enable VPC flow logs for the VPC and re-run in 14+ days",
                f"posturanet fix {finding.resource.id}",
            ],
            why="PosturaNet never changes a resource without usage evidence",
            unknown=True,
        )
    minimum = Confidence(config.evidence.min_confidence_for_pr)
    weak = not at_least(obs.confidence, minimum)
    if weak and not dry:
        raise StageStop(
            "evidence",
            f"confidence {obs.confidence.value} ({obs.window.days} days, "
            f"{obs.window.coverage_ratio:.0%} coverage); needs {minimum.value}",
            ["re-run when more flow-log history exists (high needs 60+ days, 95% coverage)"],
            unknown=True,
        )
    record.stages.append(
        StageResult(
            name="evidence",
            status=StageStatus.WARN if weak else StageStatus.OK,
            summary=f"{_source_label(obs.source)} · {obs.window.days} days · "
            f"confidence {obs.confidence.value} · {len(obs.items)} sources",
            details=_evidence_rows(obs),
            expand=True,
        )
    )

    # --- contract
    path = contract_path(repo, config.contracts.dir, loc.address)
    rel_path = path.relative_to(repo).as_posix()
    existing = load_contract(path)
    original_contract = path.read_text(encoding="utf-8") if path.is_file() else None

    sg: SecurityGroupSource | SeparateRules | cfn.CfnSecurityGroup
    rule_changes: dict[str, str] | None = None
    if res is not None:
        sg = cfn.parse_sg(res)
    else:
        assert match is not None
        root = repo / config.terraform.root
        sg = read_group(repo, root, loc.address, repo / loc.file, loc.line)
    current = sg.rules()
    open_rules = [r for r in current if r.is_world]

    if existing is not None and existing.status == "approved":
        if existing.resource != loc.address:
            raise StageStop("contract", f"{rel_path} is for {existing.resource}, not {loc.address}")
        contract, contract_text = existing, None
        contract_summary = f"approved contract · {rel_path}"
    else:
        draft = build_contract(
            obs, open_rules, account=finding.resource.account, region=finding.resource.region
        )
        contract = merge_human_fields(draft, existing)
        contract_text = dump_contract(contract)
        if not dry:
            write_contract(path, contract)
        verb = "built (not written)" if dry else "draft written"
        contract_summary = f"{verb} · {rel_path}"
    review = len(contract.needs_review)
    record.contract_file = rel_path
    record.stages.append(
        StageResult(
            name="contract",
            status=StageStatus.WARN if review else StageStatus.OK,
            summary=contract_summary
            + (
                f" · {review} {'source needs' if review == 1 else 'sources need'} review"
                if review
                else ""
            ),
        )
    )

    if ctx.stop_after == "contract":
        _skip_rest(record, after="contract", summary="not requested")
        record.result = "CONTRACT"
        record.result_detail = (
            f"{len(contract.must_allow)} must_allow · {len(contract.must_deny)} must_deny · "
            f"{review} needs review"
        )
        record.unknowns = [contract.unknown_risk]
        record.next_steps = [f"review {rel_path}, then merge it to approve"]
        return record, None

    # --- fix
    if not open_rules:
        raise StageStop(
            "fix",
            "no ingress block open to 0.0.0.0/0 or ::/0 found in the code",
            ["the open rule may live outside this file or only in AWS (drift); check by hand"],
        )
    # A group's state doesn't reliably list its separate rules; the plan's drift check does.
    in_state = match.ingress if match is not None and not isinstance(sg, SeparateRules) else None
    if isinstance(sg, SecurityGroupSource) and any(b.refs for b in sg.blocks):
        # A variable's value can come from outside the repo, so only the live rules confirm it.
        if in_state is None or sorted(set(rules_from_state(in_state))) != current:
            raise StageStop(
                "fix",
                "a variable or local sets this group's rules, and its value in the code doesn't "
                "match the rules in the Terraform state",
                ["it may be set outside the repo (TF_VAR_*, -var, a tfvars file); fix it by hand"],
            )
        loc.drift = False
    if in_state is not None and not has_non_cidr_sources(in_state):
        if sorted(set(rules_from_state(in_state))) != current:
            loc.drift = True
            raise StageStop(
                "fix",
                "drift: ingress in state differs from the code",
                ["run terraform plan and resolve the drift, then re-run"],
            )
        loc.drift = False
    synth = synthesize(contract, current, config.synthesis)
    if pul is not None:
        diff = pulumi.sg_diff(repo, pul, synth)
    elif target is not None:
        diff = cdk.sg_diff(repo, target, synth)
    elif isinstance(sg, cfn.CfnSecurityGroup):
        diff = cfn.sg_diff(repo, sg, synth)
    elif isinstance(sg, SeparateRules):
        diff, rule_changes = sg.edit(repo, synth)
    else:
        diff = make_diff(repo, sg, synth, loc.address)
    record.diff = diff
    record.stages.append(StageResult(name="fix", status=StageStatus.OK, summary=diff.summary))

    # --- validate
    if pul is not None:
        report = pulumi.validate_sg(repo, pul, diff, synth, contract, finding.control_id, config)
    elif target is not None:
        report = cdk.validate_sg(
            target,
            diff,
            synth,
            contract,
            finding.control_id,
            config,
            ctx.aws,
            ctx.cdk,
            offline=dry,
        )
    elif res is not None:
        report = cfn.validate_sg(
            res,
            diff,
            synth,
            contract,
            finding.control_id,
            config,
            ctx.aws,
            offline=dry,
            changeset=ctx.changeset,
        )
    else:
        tf = ctx.terraform or SubprocessTerraform(
            config.terraform.binary, config.validation.timeout_s
        )
        report = validate(
            ValidationInputs(
                repo=repo,
                finding=finding,
                location=loc,
                diff=diff,
                contract=contract,
                synthesis=synth,
                config=config,
                state_path=ctx.state_path,
                rule_changes=rule_changes,
            ),
            tf,
            offline=dry,
        )
    record.validation = report
    _record_validation(record, report, dry=dry)

    key = idempotency_key(issue(finding.control_id, loc.address), contract, diff.sha256)
    proposal = Proposal(
        finding=finding,
        location=loc,
        observations=obs,
        contract=contract,
        contract_file=rel_path,
        contract_text=contract_text,
        synthesis=synth,
        diff=diff,
        report=report,
        idempotency_key=key,
        unknowns=[
            *_unknowns(record, synth.out_of_scope),
            *([_RULE_SWAP] if rule_changes and synth.added else []),
            *_unused_refs(diff),
        ],
    )
    record.unknowns = [contract.unknown_risk, *proposal.unknowns]

    # --- deliver
    if ctx.mode != "open-pr":
        why = "dry run" if dry else "not requested (pass --open-pr)"
        record.stages.append(StageResult(name="deliver", status=StageStatus.SKIPPED, summary=why))
        record.result = "DRY RUN" if dry else "VALIDATED"
        record.result_detail = f"risk {proposal.risk} · disruption {proposal.disruption}" + (
            " · no AWS calls, no changes" if dry else ""
        )
        record.next_steps = (
            [f"drop --dry-run to run {_preview(loc.address)} with the read-only role"]
            if dry
            else ["re-run with --open-pr to open the pull request"]
        )
        if review:
            record.next_steps.insert(0, f"confirm the owner of {review} needs-review source(s)")
        return record, proposal

    gh = ctx.github or _forge(config, ctx)
    original = target.original if target is not None else sg.text
    local_originals: dict[str, str | None] = {f.path: original for f in diff.files}
    if pul is not None:
        local_originals = {f.path: pul.original_of(repo / f.path) for f in diff.files}
    if contract_text is not None:
        local_originals[rel_path] = original_contract
    result = deliver(
        gh,
        proposal,
        base=_base(config),
        labels=config.delivery.labels,
        max_open=config.delivery.max_open_prs,
        local_originals=local_originals,
        run_id=f"run_{record.started_at:%Y%m%dT%H%M%SZ}",
    )
    record.pr_url = result.url
    done = {"opened": "PR opened", "updated": "PR updated", "unchanged": "PR already open"}
    record.stages.append(
        StageResult(
            name="deliver",
            status=StageStatus.OK,
            summary=f"{done[result.action]} → {result.url}",
        )
    )
    record.result = "OPENED"
    record.result_detail = f"risk {proposal.risk} · disruption {proposal.disruption}"
    record.next_steps = [
        f"review and merge PR #{result.number}",
        f"after apply, re-run `posturanet fix {finding.resource.id}` to confirm the finding clears",
    ]
    if proposal.draft:
        record.next_steps.insert(
            0, f"confirm or remove the internet sources in {rel_path}; until then it's a draft"
        )
    return record, proposal


def _ingest_stage(finding: Finding) -> StageResult:
    return StageResult(
        name="ingest",
        status=StageStatus.OK,
        summary=" · ".join(
            [
                finding.source
                if finding.source == finding.control_id
                else f"{finding.source} {finding.control_id}",
                finding.resource.id,
                finding.severity.value,
            ]
        ),
    )


def _record_validation(record: RunRecord, report: ValidationReport, *, dry: bool) -> None:
    """Append the validate stage; stop the run unless every required check passed."""
    required = [c for c in report.checks if c.required]
    passed = [c for c in required if c.result.value == "pass"]
    notes = [
        f"{c.id} {c.result.value.upper()} ({c.detail})"
        for c in report.checks
        if not c.required and c.result.value != "pass"
    ]
    failing = [
        f"{c.id} {c.result.value.upper()} · {c.detail}"
        for c in required
        if c.result.value != "pass"
    ]
    summary = f"{len(passed)}/{len(required)} required checks PASS" + (
        " · " + " · ".join(notes) if notes else ""
    )
    if report.status is ReportStatus.FAIL:
        record.stages.append(
            StageResult(
                name="validate", status=StageStatus.FAIL, summary=failing[0], details=failing[1:]
            )
        )
        raise _validation_stop(report_failures=failing, exit_code=4)
    if report.status is ReportStatus.INCOMPLETE:
        if not dry:
            record.stages.append(
                StageResult(
                    name="validate",
                    status=StageStatus.FAIL,
                    summary=failing[0],
                    details=failing[1:],
                )
            )
            raise _validation_stop(report_failures=failing, exit_code=3)
        record.stages.append(
            StageResult(
                name="validate",
                status=StageStatus.WARN,
                summary=summary + " · INCOMPLETE (dry run)",
                details=failing,
                expand=True,
            )
        )
    else:
        record.stages.append(StageResult(name="validate", status=StageStatus.OK, summary=summary))


def _run_config(
    finding: Finding,
    repo: Path,
    config: Config,
    ctx: Context,
    record: RunRecord,
    *,
    iac: Literal["terraform", "cloudformation", "cdk"] = "terraform",
) -> tuple[RunRecord, Proposal | None]:
    """Attribute fixes (FR-48): no evidence or contract; the change removes no access."""
    dry = ctx.mode == "dry-run"
    rows = fixes_for(finding.control_id)
    if ctx.stop_after == "contract":
        raise StageStop(
            "contract",
            f"{finding.control_id} is an attribute fix; it has no behavior contract",
            [f"run `posturanet fix {record.target}` instead"],
        )

    # --- locate
    res: cfn.CfnResource | None = None
    attr_cdk: cdk.CdkTarget | None = None
    if iac in ("cloudformation", "cdk"):
        rows = [r for r in (row.for_cfn() for row in rows) if r is not None]
        if not rows:
            raise StageStop(
                "fix",
                f"{finding.control_id} has no CloudFormation property mapping yet",
                ["set the property in the template by hand"]
                if iac == "cloudformation"
                else ["set the construct prop by hand"],
                unknown=True,
            )
        types = list(dict.fromkeys(r.resource_type for r in rows))
        if iac == "cdk":
            loc, attr_cdk = cdk.locate(
                finding, repo, config, ctx.state_path, ctx.aws, types, ctx.cdk, dry=dry,
                any_l2=True,
            )  # fmt: skip
            rtype = attr_cdk.res.type
        else:
            loc, res = cfn.locate(finding, repo, config, ctx.state_path, ctx.aws, types)
            rtype = res.type
    else:
        s3_fetch = boto3_s3_fetch(ctx.aws) if ctx.aws is not None else None
        loc, match = locate_match(
            finding,
            repo,
            config,
            ctx.state_path,
            s3_fetch,
            resource_types=list(dict.fromkeys(r.resource_type for r in rows)),
            account_scope=rows[0].scope == "account",
        )
        rtype = match.type
    record.location = loc
    owners = ", ".join(loc.owners) if loc.owners else "no owner found"
    record.stages.append(
        StageResult(
            name="locate",
            status=StageStatus.OK,
            summary=f"{loc.file}:{loc.line} → {loc.address} · {owners}",
            details=loc.reasoning,
        )
    )
    fix = next(r for r in rows if r.resource_type == rtype)
    record.stages.append(
        StageResult(
            name="evidence",
            status=StageStatus.SKIPPED,
            summary=(
                "not collected for attribute fixes: this one can cut access, see the risk note"
                if fix.risk == "medium"
                else "not needed: this setting doesn't remove access or traffic"
            ),
        )
    )
    record.stages.append(
        StageResult(
            name="contract",
            status=StageStatus.SKIPPED,
            summary="not needed: attribute fixes have no behavior contract",
        )
    )

    # --- fix
    if "[" in loc.address:
        raise StageStop(
            "fix",
            f"{loc.address} uses count or for_each; the edit would change every instance",
            ["fix this resource by hand for now"],
        )
    if attr_cdk is not None:
        diff, already = cdk.attr_diff(repo, attr_cdk, fix)
        original = attr_cdk.original
    elif res is not None:
        diff, already = cfn.attr_diff(repo, res, fix)
        original = res.template.on_disk(res.template.text)
    else:
        diff, edit, original = edit_resource(repo, loc.file, loc.line, loc.address, fix)
        already = edit.already
    record.diff = diff
    record.stages.append(
        StageResult(
            name="fix",
            status=StageStatus.OK,
            summary=f"{fix.control} · {diff.summary}",
            details=[f"already set: {a}" for a in already],
        )
    )

    # --- validate
    if attr_cdk is not None:
        report = cdk.validate_attr(attr_cdk, diff, fix, config, ctx.aws, ctx.cdk, offline=dry)
    elif res is not None:
        report = cfn.validate_attr(
            res, diff, fix, config, ctx.aws, offline=dry, changeset=ctx.changeset
        )
    else:
        tf = ctx.terraform or SubprocessTerraform(
            config.terraform.binary, config.validation.timeout_s
        )
        report = validate_config_fix(
            repo=repo,
            fix=fix,
            address=loc.address,
            file=loc.file,
            line=loc.line,
            diff=diff,
            config=config,
            tf=tf,
            state_path=ctx.state_path,
            offline=dry,
        )
    record.validation = report
    _record_validation(record, report, dry=dry)

    unknowns: list[str] = []
    if not loc.owners:
        unknowns.append("owner: no CODEOWNERS rule matches the file")
    if dry:
        unknowns.append(_drift_unknown(loc.address))
    proposal = ConfigProposal(
        finding=finding,
        location=loc,
        fix=fix,
        diff=diff,
        report=report,
        already=already,
        unknowns=unknowns,
    )
    record.unknowns = [*([fix.note] if fix.note else []), *unknowns]
    detail = f"risk {proposal.risk} · disruption {proposal.disruption}"

    # --- deliver
    if ctx.mode != "open-pr":
        why = "dry run" if dry else "not requested (pass --open-pr)"
        record.stages.append(StageResult(name="deliver", status=StageStatus.SKIPPED, summary=why))
        record.result = "DRY RUN" if dry else "VALIDATED"
        record.result_detail = detail + (" · no AWS calls, no changes" if dry else "")
        record.next_steps = (
            [f"drop --dry-run to run {_preview(loc.address)} with the read-only role"]
            if dry
            else ["re-run with --open-pr to open the pull request"]
        )
        return record, None

    gh = ctx.github or _forge(config, ctx)
    result = push_pr(
        gh,
        PullRequest(
            finding_id=finding.finding_id,
            issue=proposal.issue,
            key=proposal.idempotency_key,
            branch=config_pr.branch(proposal),
            title=config_pr.title(proposal),
            body=config_pr.body(proposal, run_id=f"run_{record.started_at:%Y%m%dT%H%M%SZ}"),
            labels=config_pr.labels(proposal, config.delivery.labels),
            writes=[
                (
                    fc.path,
                    fc.new_content,
                    f"fix(security): {fix.control} {loc.address} [posturanet]",
                )
                for fc in diff.files
            ],
        ),
        base=_base(config),
        max_open=config.delivery.max_open_prs,
        local_originals={loc.file: original},
    )
    record.pr_url = result.url
    done = {"opened": "PR opened", "updated": "PR updated", "unchanged": "PR already open"}
    record.stages.append(
        StageResult(
            name="deliver", status=StageStatus.OK, summary=f"{done[result.action]} → {result.url}"
        )
    )
    record.result = "OPENED"
    record.result_detail = detail
    record.next_steps = [
        f"review and merge PR #{result.number}",
        "after apply, re-run on the finding to confirm the control passes",
    ]
    return record, None


def _run_s3(
    finding: Finding,
    repo: Path,
    config: Config,
    ctx: Context,
    record: RunRecord,
    *,
    iac: Literal["terraform", "cloudformation", "cdk", "pulumi"] = "terraform",
) -> tuple[RunRecord, Proposal | None]:
    """S3 Block Public Access (FR-50): evidence that nothing uses public access, then the fix."""
    dry = ctx.mode == "dry-run"
    control = finding.control_id
    if control not in s3fix.CONTROLS:
        raise StageStop(
            "ingest",
            f"{control} is not fixed automatically: the setting forces resource replacement"
            if control == "S3.19"
            else f"control {control} is not a supported S3 fix",
            ["`posturanet fixes list` shows every control PosturaNet fixes"],
        )
    record.stages.append(_ingest_stage(finding))
    scope = s3fix.CONTROLS[control]
    fix = s3fix.fix_for(control)

    # --- locate
    res: cfn.CfnResource | None = None
    target_cdk: cdk.CdkTarget | None = None
    s3_pul: pulumi.PulumiTarget | None = None
    bucket: str | None = None
    if iac in ("cloudformation", "cdk", "pulumi"):
        if scope == "account":
            raise StageStop(
                "locate",
                f"{control} is the account-level S3 Block Public Access setting; "
                + (
                    "PosturaNet edits only existing literals in Pulumi programs and won't add "
                    "an aws.s3.AccountPublicAccessBlock"
                    if iac == "pulumi"
                    else "CloudFormation has no resource type for it, so there is no template "
                    "line to change"
                ),
                [
                    "if the account has a Terraform repo, run PosturaNet there: it adds an "
                    "`aws_s3_account_public_access_block` resource",
                    "otherwise a person turns it on in the S3 console (Block Public Access "
                    "settings for this account) or runs "
                    "`aws s3control put-public-access-block`; PosturaNet won't run it",
                ],
                unknown=True,
            )
        if iac == "pulumi":
            loc, s3_pul = pulumi.locate(finding, repo, config, ctx.state_path, [cfn.BUCKET_TYPE])
            res = s3_pul.res
        elif iac == "cdk":
            loc, target_cdk = cdk.locate(
                finding, repo, config, ctx.state_path, ctx.aws, [cfn.BUCKET_TYPE], ctx.cdk, dry=dry
            )
            res = target_cdk.res
        else:
            loc, res = cfn.locate(finding, repo, config, ctx.state_path, ctx.aws, [cfn.BUCKET_TYPE])
        bucket = finding.resource.id
        target = s3fix.S3Target("update", loc.address, loc.file, loc.line, bucket)
    elif scope == "bucket":
        s3_fetch = boto3_s3_fetch(ctx.aws) if ctx.aws is not None else None
        state, state_label = load_repo_state(repo, config, ctx.state_path, s3_fetch)
        loc, match = locate_match(
            finding, repo, config, ctx.state_path, s3_fetch, resource_types=["aws_s3_bucket"]
        )
        bucket = finding.resource.id
        target = s3fix.find_target(control, repo, config, state, loc, match, bucket)
    else:
        s3_fetch = boto3_s3_fetch(ctx.aws) if ctx.aws is not None else None
        state, state_label = load_repo_state(repo, config, ctx.state_path, s3_fetch)
        target = s3fix.find_target(control, repo, config, state, None, None, None)
        codeowners = find_codeowners(repo)
        owners = owners_for(codeowners, target.file) if codeowners is not None else []
        loc = Location(
            address=target.address,
            file=target.file,
            line=target.line,
            state_source=state_label,
            owners=owners,
            confidence=Confidence.HIGH if owners else Confidence.MEDIUM,
            reasoning=[f"account setting {state_label}"],
        )
    record.location = loc
    owners_text = ", ".join(loc.owners) if loc.owners else "no owner found"
    block = (
        f"aws.s3.BucketPublicAccessBlock {s3_pul.state.name}"
        if s3_pul is not None
        else f"blockPublicAccess on {target_cdk.construct_path}"
        if target_cdk is not None
        else f"PublicAccessBlockConfiguration on {res.logical_id}"
        if res is not None
        else f"public access block {target.address} (exists)"
        if target.action == "update"
        else f"public access block {target.address} (new, in {target.file})"
    )
    record.stages.append(
        StageResult(
            name="locate",
            status=StageStatus.OK,
            summary=f"{loc.file}:{loc.line} → {loc.address} · {owners_text}",
            details=[*loc.reasoning, block],
        )
    )

    # --- evidence
    path = getattr(ctx.evidence, "path", None)
    source: S3Source | None = None
    if isinstance(path, Path):
        source = FileS3Source(path)
    elif not dry:
        if ctx.aws is None:
            raise StageStop("evidence", "no AWS access configured")
        source = LiveS3Source(ctx.aws("s3"), ctx.aws("cloudfront"), finding.resource.account)
    if source is None:
        _skip_rest(record, after="locate", summary="dry run: pass --evidence-file to go further")
        record.result = "DRY RUN"
        record.result_detail = "ingest and locate complete · no AWS calls, no changes"
        record.next_steps = [
            "re-run with --evidence-file <s3-evidence.json> to see the proposed fix offline",
            "or drop --dry-run to read the bucket settings and access logs read-only",
        ]
        return record, None

    cpath = contract_path(repo, config.contracts.dir, target.address)
    rel_contract = cpath.relative_to(repo).as_posix()
    existing = s3contract.load(cpath)
    original_contract = cpath.read_text(encoding="utf-8") if cpath.is_file() else None
    end = ctx.clock().date()
    start = end - timedelta(days=ctx.window_days or config.evidence.window_days)
    facts = source.bucket(bucket, start, end) if bucket is not None else source.account(start, end)
    ev = analyze(
        facts, scope=scope, source=source.source, reviewed=frozenset(s3contract.reviewed(existing))
    )
    record.s3_evidence = ev

    # --- contract (written before any evidence stop, so a human can review it)
    if existing is not None and existing.status == "approved":
        contract, contract_text = existing, None
        contract_summary = f"approved contract · {rel_contract}"
    else:
        draft = s3contract.build(
            ev,
            resource=target.address,
            account=finding.resource.account,
            region=finding.resource.region,
            today=end,
        )
        contract = s3contract.merge(draft, existing)
        contract_text = s3contract.dump(contract)
        if not dry:
            s3contract.write(cpath, contract)
        contract_summary = f"{'built (not written)' if dry else 'draft written'} · {rel_contract}"
    record.contract_file = rel_contract

    window = (
        f"{ev.window_days} days · {ev.coverage_ratio:.0%} coverage · " if ev.window_days else ""
    )
    ev_summary = f"{ev.source.replace('_', ' ')} · {window}confidence {ev.confidence.value}"
    if ev.blockers:
        record.stages.append(
            StageResult(
                name="evidence",
                status=StageStatus.FAIL,
                summary=f"{len(ev.blockers)} blocker(s) · {ev_summary}",
                details=ev.blockers,
                expand=True,
            )
        )
        raise StageStop(
            "evidence",
            ev.blockers[0],
            [
                "ask the owners to move this access off public reads (CloudFront with origin "
                "access control, presigned URLs, or a bucket policy for named accounts)",
                f"review the draft contract {rel_contract}"
                if not dry
                else "re-run without --dry-run to write the draft contract",
                f"then re-run `posturanet fix {record.target}`",
            ],
            why="blocking public access would break this use; PosturaNet never removes access "
            "that the evidence shows in use",
        )
    if ev.confidence is Confidence.NONE:
        raise StageStop(
            "evidence",
            f"{ev.basis} · confidence none",
            [
                "enable S3 server access logging on the bucket and re-run in 14+ days",
                "or pass --evidence-file with an access-log export (docs/02 §14.2)",
            ],
            why="PosturaNet never changes a resource without usage evidence",
            unknown=True,
        )
    minimum = Confidence(config.evidence.min_confidence_for_pr)
    weak = not at_least(ev.confidence, minimum)
    if weak and not dry:
        raise StageStop(
            "evidence",
            f"confidence {ev.confidence.value} ({ev_summary}); needs {minimum.value}",
            ["re-run when more access-log history exists (high needs 60+ days, 95% coverage)"],
            unknown=True,
        )
    record.stages.append(
        StageResult(
            name="evidence",
            status=StageStatus.WARN if weak else StageStatus.OK,
            summary=f"{ev.basis} · {ev_summary}",
            details=_s3_rows(ev),
            expand=True,
        )
    )
    review = len(contract.needs_review)
    record.stages.append(
        StageResult(name="contract", status=StageStatus.OK, summary=contract_summary)
    )
    if ctx.stop_after == "contract":
        _skip_rest(record, after="contract", summary="not requested")
        record.result = "CONTRACT"
        record.result_detail = f"{len(contract.must_keep)} must_keep · {review} needs review"
        record.unknowns = [contract.unknown_risk]
        record.next_steps = [f"review {rel_contract}, then merge it to approve"]
        return record, None

    # --- fix
    original: str | None
    already: list[str] = []
    if s3_pul is not None:
        diff, original = pulumi.s3_diff(repo, s3_pul), s3_pul.original
    elif target_cdk is not None:
        diff, original = cdk.s3_diff(repo, target_cdk), target_cdk.original
    elif res is not None:
        diff, already = cfn.s3_diff(repo, res)
        original = res.template.on_disk(res.template.text)
    else:
        diff, target, original, already = s3fix.apply_fix(repo, target)
    record.diff = diff
    record.stages.append(
        StageResult(
            name="fix",
            status=StageStatus.OK,
            summary=f"{control} · {diff.summary}",
            details=[f"already set: {a}" for a in already],
        )
    )

    # --- validate
    if s3_pul is not None:
        report = pulumi.validate_s3(repo, s3_pul, diff, control, config)
    elif target_cdk is not None:
        report = cdk.validate_s3(target_cdk, diff, control, config, ctx.aws, ctx.cdk, offline=dry)
    elif res is not None:
        report = cfn.validate_s3(
            res, diff, control, config, ctx.aws, offline=dry, changeset=ctx.changeset
        )
    else:
        tf = ctx.terraform or SubprocessTerraform(
            config.terraform.binary, config.validation.timeout_s
        )
        report = validate_config_fix(
            repo=repo,
            fix=fix,
            address=target.address,
            file=target.file,
            line=target.line,
            diff=diff,
            config=config,
            tf=tf,
            state_path=ctx.state_path,
            offline=dry,
            create=target.action == "create",
        )
    record.validation = report
    _record_validation(record, report, dry=dry)

    unknowns = [contract.unknown_risk]
    if not loc.owners:
        unknowns.append("owner: no CODEOWNERS rule matches the file")
    if dry and loc.drift is None:
        unknowns.append(_drift_unknown(loc.address))
    if any(b.exposure.public for b in ev.buckets):
        unknowns.append(
            "the public bucket policy or ACL stays in the code; Block Public Access overrides "
            "it. Remove it in a follow-up."
        )
    if scope == "account":
        unknowns.append("the account setting also applies to buckets created later")
    proposal = s3pr.S3Proposal(
        finding=finding,
        location=loc,
        target=target,
        fix=fix,
        evidence=ev,
        diff=diff,
        report=report,
        contract_file=rel_contract,
        already=already,
        unknowns=unknowns,
    )
    record.unknowns = unknowns
    detail = f"risk {proposal.risk} · disruption {proposal.disruption}"

    # --- deliver
    if ctx.mode != "open-pr":
        why = "dry run" if dry else "not requested (pass --open-pr)"
        record.stages.append(StageResult(name="deliver", status=StageStatus.SKIPPED, summary=why))
        record.result = "DRY RUN" if dry else "VALIDATED"
        record.result_detail = detail + (" · no AWS calls, no changes" if dry else "")
        record.next_steps = (
            [f"drop --dry-run to read the bucket and run {_preview(loc.address)} read-only"]
            if dry
            else ["re-run with --open-pr to open the pull request"]
        )
        return record, None

    gh = ctx.github or _forge(config, ctx)
    message = f"fix(security): {control} {target.address} [posturanet]"
    writes = [(fc.path, fc.new_content, message) for fc in diff.files]
    originals: dict[str, str | None] = {target.file: original}
    if contract_text is not None:
        writes.append((rel_contract, contract_text, f"chore(posturanet): contract {rel_contract}"))
        originals[rel_contract] = original_contract
    result = push_pr(
        gh,
        PullRequest(
            finding_id=finding.finding_id,
            issue=proposal.issue,
            key=proposal.idempotency_key,
            branch=s3pr.branch(proposal),
            title=s3pr.title(proposal),
            body=s3pr.body(proposal, run_id=f"run_{record.started_at:%Y%m%dT%H%M%SZ}"),
            labels=s3pr.labels(proposal, config.delivery.labels),
            writes=writes,
        ),
        base=_base(config),
        max_open=config.delivery.max_open_prs,
        local_originals=originals,
    )
    record.pr_url = result.url
    done = {"opened": "PR opened", "updated": "PR updated", "unchanged": "PR already open"}
    record.stages.append(
        StageResult(
            name="deliver", status=StageStatus.OK, summary=f"{done[result.action]} → {result.url}"
        )
    )
    record.result = "OPENED"
    record.result_detail = detail
    record.next_steps = [
        f"review and merge PR #{result.number}",
        f"after apply, run `posturanet verify {result.url}`",
    ]
    return record, None


def _run_iam(
    finding: Finding,
    repo: Path,
    config: Config,
    ctx: Context,
    record: RunRecord,
    *,
    iac: Literal["terraform", "cloudformation", "cdk", "pulumi"] = "terraform",
) -> tuple[RunRecord, Proposal | None]:
    """IAM least privilege (FR-51): replace wildcard actions with the actions in use."""
    dry = ctx.mode == "dry-run"
    control = finding.control_id
    if control not in iamfix.CONTROLS:
        raise StageStop(
            "ingest",
            f"control {control} is not a supported IAM fix",
            ["`posturanet fixes list` shows every control PosturaNet fixes"],
        )
    record.stages.append(_ingest_stage(finding))

    # --- locate
    doc: PolicyDoc | None = None
    policy: cfn.CfnPolicy | None = None
    iam_cdk: cdk.CdkTarget | None = None
    iam_pul: pulumi.PulumiTarget | None = None
    if iac == "pulumi":
        loc, iam_pul = pulumi.locate(finding, repo, config, ctx.state_path, [cfn.POLICY_TYPE])
        statements, form = cfn.parse_policy(iam_pul.res).statements, "pulumi"
        doc_file, doc_original = loc.file, iam_pul.original
        where = f"policy of {iam_pul.state.name} in {loc.file}"
    elif iac == "cdk":
        loc, iam_cdk = cdk.locate(
            finding, repo, config, ctx.state_path, ctx.aws, [cfn.POLICY_TYPE], ctx.cdk, dry=dry
        )
        statements, form = cfn.parse_policy(iam_cdk.res).statements, "cdk"
        doc_file, doc_original = loc.file, iam_cdk.original
        where = f"PolicyStatements of {iam_cdk.construct_path} in {loc.file}"
    elif iac == "cloudformation":
        loc, res = cfn.locate(finding, repo, config, ctx.state_path, ctx.aws, cfn.IAM_TYPES)
        policy = cfn.select_policy(res, control)
        loc = loc.model_copy(update={"address": policy.address, "line": policy.res.line})
        statements, form = policy.statements, "cloudformation"
        doc_file, doc_original = loc.file, res.template.on_disk(res.template.text)
        where = f"PolicyDocument of {policy.where} in {loc.file}"
    else:
        s3_fetch = boto3_s3_fetch(ctx.aws) if ctx.aws is not None else None
        loc, match = locate_match(
            finding, repo, config, ctx.state_path, s3_fetch, resource_types=[iamfix.POLICY_TYPE]
        )
        if "[" in loc.address:
            raise StageStop(
                "fix",
                f"{loc.address} uses count or for_each; PosturaNet won't edit every instance",
                ["shrink this policy by hand for now"],
            )
        directory, _ = module_dir(match, repo, config)
        doc = iamfix.load_document(directory, repo / loc.file, loc.line)
        statements, form = doc.statements, doc.form
        doc_file = doc.file.resolve().relative_to(repo.resolve()).as_posix()
        doc_original = doc.original
        where = f"{doc.form} in {doc_file}:{doc.line}"
    record.location = loc
    owners_text = ", ".join(loc.owners) if loc.owners else "no owner found"
    record.stages.append(
        StageResult(
            name="locate",
            status=StageStatus.OK,
            summary=f"{loc.file}:{loc.line} → {loc.address} · {owners_text}",
            details=[*loc.reasoning, f"policy document: {where}"],
        )
    )
    arn = finding.resource.arn or finding.resource.id

    # --- evidence
    path = getattr(ctx.evidence, "path", None)
    source: IamSource | None = None
    if isinstance(path, Path):
        source = FileIamSource(path)
    elif not dry:
        if ctx.aws is None:
            raise StageStop("evidence", "no AWS access configured")
        source = LiveIamSource(ctx.aws("iam"))
    if source is None:
        _skip_rest(record, after="locate", summary="dry run: pass --evidence-file to go further")
        record.result = "DRY RUN"
        record.result_detail = "ingest and locate complete · no AWS calls, no changes"
        record.next_steps = [
            "re-run with --evidence-file <iam-evidence.json> to see the proposed fix offline",
            "or drop --dry-run to read IAM last-accessed data with the read-only role",
        ]
        return record, None
    today = ctx.clock().date()
    ev = source.policy(arn, today)
    lake = config.evidence.cloudtrail_lake
    if lake.enabled and lake.event_data_store and isinstance(source, LiveIamSource):
        assert ctx.aws is not None  # LiveIamSource is only built with AWS access
        history = CloudTrailLake(ctx.aws("cloudtrail"), lake.event_data_store)
        ev = with_history(
            ev, history.actions(ev.principals, today - timedelta(days=lake.lookback_days), today)
        )
    record.iam_evidence = ev
    use = iam_usage(ev)

    cpath = contract_path(repo, config.contracts.dir, loc.address)
    rel_contract = cpath.relative_to(repo).as_posix()
    existing = iamcontract.load(cpath)
    original_contract = cpath.read_text(encoding="utf-8") if cpath.is_file() else None
    reviewed, extra = iamcontract.approved_extras(existing)
    if ctx.approval is not None:
        reviewed |= {s.lower() for s in ctx.approval.reviewed_services}
        extra = [*extra, *ctx.approval.keep]
    result = shrink(control, statements, use, reviewed=reviewed, extra=extra)
    removed = sorted({p for c in result.changes for p in c.removed})

    # --- contract (written before any evidence stop, so a human can review it)
    if existing is not None and existing.status == "approved" and ctx.approval is None:
        contract_text = None
        contract_summary = f"approved contract · {rel_contract}"
    else:
        draft = iamcontract.build(
            ev,
            resource=loc.address,
            account=finding.resource.account,
            removed=removed,
            blockers=result.blockers,
            today=today,
        )
        contract = iamcontract.merge(draft, existing)
        if ctx.approval is not None:
            contract = iamcontract.approve(contract, ctx.approval)
        contract_text = iamcontract.dump(contract)
        write = not dry and not ctx.preview
        if write:
            iamcontract.write(cpath, contract)
        state = ("draft written" if write else "built (not written)") + f" · {rel_contract}"
        if ctx.approval is not None:
            state = f"approved by {ctx.approval.by} · " + state.replace("draft ", "")
        contract_summary = state
    record.contract_file = rel_contract

    principals = len(ev.principals)
    ev_summary = (
        f"{ev.source.replace('_', ' ')} · policy age {ev.age_days} days · "
        f"{principals} principal(s) · confidence {ev.confidence.value}"
    )
    if principals == 0:
        raise StageStop(
            "evidence",
            "the policy isn't attached to any role, user or group",
            ["if it's unused, delete it by hand; there is nothing to shrink it to"],
            why="with no principals there is no usage to keep",
            unknown=True,
        )
    if result.blockers:
        record.approvals = result.approvable if result.only_approvable else []
        record.stages.append(
            StageResult(
                name="evidence",
                status=StageStatus.FAIL,
                summary=f"{len(result.blockers)} blocker(s) · {ev_summary}",
                details=result.blockers,
                expand=True,
            )
        )
        raise StageStop(
            "evidence",
            result.blockers[0],
            [
                f"review the draft contract {rel_contract}: add the actions you need to "
                "must_allow and list reviewed services in reviewed_services, then merge it"
                if not dry
                else "re-run without --dry-run to write the draft contract",
                f"then re-run `posturanet fix {record.target}`",
                *(
                    ["or run the same command at a terminal to approve each item there"]
                    if record.approvals
                    else []
                ),
            ],
            why="PosturaNet never removes access it can't show is unused",
        )
    if not result.changes:
        raise StageStop(
            "fix",
            f"no Allow statement in the code has the wildcard {control} flags",
            [
                "the wildcard may come from another policy version or drift; "
                f"run {_preview(loc.address)}"
            ],
        )
    minimum = Confidence(config.evidence.min_confidence_for_pr)
    weak = not at_least(ev.confidence, minimum)
    if weak and not dry:
        raise StageStop(
            "evidence",
            f"confidence {ev.confidence.value} ({ev_summary}); needs {minimum.value}",
            ["re-run when the policy has 14+ days of use (high needs 60+ days)"],
            unknown=True,
        )
    record.stages.append(
        StageResult(
            name="evidence",
            status=StageStatus.WARN if weak else StageStatus.OK,
            summary=ev_summary,
            details=[
                f"  {u.action:<44} last used {u.last_seen}" for u in ev.used()[:_MAX_DETAIL_ROWS]
            ],
            expand=True,
        )
    )
    record.stages.append(
        StageResult(name="contract", status=StageStatus.OK, summary=contract_summary)
    )
    if ctx.stop_after == "contract":
        _skip_rest(record, after="contract", summary="not requested")
        record.result = "CONTRACT"
        record.result_detail = f"{len(ev.used())} used action(s) · {len(removed)} wildcard(s)"
        record.next_steps = [f"review {rel_contract}, then merge it to approve"]
        return record, None

    # --- fix
    if iam_pul is not None:
        diff = pulumi.iam_diff(repo, iam_pul, result.changes)
    elif iam_cdk is not None:
        diff = cdk.iam_diff(repo, iam_cdk, result.changes)
    elif policy is not None:
        diff = cfn.iam_diff(repo, policy, result.changes)
    else:
        assert doc is not None
        diff = iamfix.apply_changes(doc, result.changes, repo)
        diff = diff.model_copy(update={"target_address": loc.address})
    record.diff = diff
    record.stages.append(
        StageResult(
            name="fix",
            status=StageStatus.OK,
            summary=f"{control} · {diff.summary}",
            details=[
                f"statement {c.statement.sid or c.statement.index + 1}: "
                f"{', '.join(c.removed)} → {len(c.after)} action(s)"
                for c in result.changes
            ],
        )
    )

    # --- validate
    if iam_pul is not None:
        report = pulumi.validate_iam(
            repo, iam_pul, diff, control, result.changes, use, extra, config
        )
    elif iam_cdk is not None:
        report = cdk.validate_iam(
            iam_cdk,
            diff,
            control,
            result.changes,
            use,
            extra,
            config,
            ctx.aws,
            ctx.cdk,
            offline=dry,
        )
    elif policy is not None:
        report = cfn.validate_iam(
            policy.res,
            diff,
            control,
            result.changes,
            use,
            extra,
            config,
            ctx.aws,
            offline=dry,
            changeset=ctx.changeset,
            name=policy.name,
        )
    else:
        assert doc is not None
        tf = ctx.terraform or SubprocessTerraform(
            config.terraform.binary, config.validation.timeout_s
        )
        report = validate_iam_fix(
            repo=repo,
            control=control,
            doc=doc,
            address=loc.address,
            diff=diff,
            changes=result.changes,
            usage=use,
            extra=extra,
            config=config,
            tf=tf,
            state_path=ctx.state_path,
            offline=dry,
        )
    record.validation = report
    _record_validation(record, report, dry=dry)

    unknowns = [
        "actions unused in IAM's tracking period (about 400 days) are removed; rare jobs may "
        "need them",
        "last-accessed data is per policy across all its principals; it can't tell which "
        "principal needs which action",
        "last-accessed data counts denied attempts as access, so kept actions may include some "
        "that another control (SCP, boundary, resource policy) already denies",
    ]
    if not loc.owners:
        unknowns.append("owner: no CODEOWNERS rule matches the file")
    if dry and loc.drift is None:
        unknowns.append(_drift_unknown(loc.address))
    proposal = iampr.IamProposal(
        finding=finding,
        location=loc,
        evidence=ev,
        changes=result.changes,
        diff=diff,
        report=report,
        contract_file=rel_contract,
        form=form,
        unknowns=unknowns,
        approval=ctx.approval,
    )
    record.unknowns = unknowns
    detail = f"risk {proposal.risk} · disruption {proposal.disruption}"

    # --- deliver
    if ctx.mode != "open-pr" or ctx.preview:
        why = (
            "preview: waiting for your approval"
            if ctx.preview
            else ("dry run" if dry else "not requested (pass --open-pr)")
        )
        record.stages.append(StageResult(name="deliver", status=StageStatus.SKIPPED, summary=why))
        record.result = "DRY RUN" if dry else "VALIDATED"
        record.result_detail = detail + (" · no AWS calls, no changes" if dry else "")
        record.next_steps = (
            [f"drop --dry-run to read IAM last-accessed data and run {_preview(loc.address)}"]
            if dry
            else ["re-run with --open-pr to open the pull request"]
        )
        return record, None

    gh = ctx.github or _forge(config, ctx)
    message = f"fix(security): {control} {loc.address} [posturanet]"
    writes = [(fc.path, fc.new_content, message) for fc in diff.files]
    originals: dict[str, str | None] = {doc_file: doc_original}
    if contract_text is not None:
        writes.append((rel_contract, contract_text, f"chore(posturanet): contract {rel_contract}"))
        originals[rel_contract] = original_contract
    pushed = push_pr(
        gh,
        PullRequest(
            finding_id=finding.finding_id,
            issue=proposal.issue,
            key=proposal.idempotency_key,
            branch=iampr.branch(proposal),
            title=iampr.title(proposal),
            body=iampr.body(proposal, run_id=f"run_{record.started_at:%Y%m%dT%H%M%SZ}"),
            labels=iampr.labels(proposal, config.delivery.labels),
            writes=writes,
        ),
        base=_base(config),
        max_open=config.delivery.max_open_prs,
        local_originals=originals,
    )
    record.pr_url = pushed.url
    done = {"opened": "PR opened", "updated": "PR updated", "unchanged": "PR already open"}
    record.stages.append(
        StageResult(
            name="deliver", status=StageStatus.OK, summary=f"{done[pushed.action]} → {pushed.url}"
        )
    )
    record.result = "OPENED"
    record.result_detail = detail
    record.next_steps = [
        f"review and merge PR #{pushed.number}",
        f"after apply, run `posturanet verify {pushed.url}` to watch for AccessDenied",
    ]
    return record, None


def _s3_rows(ev: S3Evidence) -> list[str]:
    rows = []
    for b in ev.buckets:
        for u in b.keeps[:_MAX_DETAIL_ROWS]:
            rows.append(
                f"  {u.requester[:40]:<40} {u.count:>7,} reqs · {u.kind.replace('_', '-')} · "
                "keeps access"
            )
    if ev.scope == "account":
        rows.append(f"  {len(ev.buckets)} bucket(s) checked; none public, ACLs disabled")
    return rows


def _validation_stop(*, report_failures: list[str], exit_code: int) -> StageStop:
    first = report_failures[0] if report_failures else "a required check did not pass"
    return StageStop(
        "validate",
        first,
        ["fix the failing check (see above), then re-run"],
        why="every required check must PASS before PosturaNet opens a PR",
        exit_code=exit_code,
    )


def _logs_insights(config: Config, ctx: Context) -> FlowSource:
    group = config.evidence.flow_logs.log_group
    if not group:
        raise StageStop(
            "evidence",
            "evidence.flow_logs.log_group is not set",
            [
                "set evidence.flow_logs.log_group in .posturanet.yml to your VPC flow-log group",
                "or pass --evidence-file with an exported flow-log aggregate",
            ],
        )
    if ctx.aws is None:
        raise StageStop("evidence", "no AWS access configured")
    return LogsInsightsSource(ctx.aws("ec2"), ctx.aws("logs"), group)


def _base(config: Config) -> str:
    d = config.delivery
    return d.gitlab.base if d.provider == "gitlab" else d.github.base


def _forge(config: Config, ctx: Context) -> GitHub | GitLab:
    return _gitlab(config, ctx) if config.delivery.provider == "gitlab" else _github(config, ctx)


def _gitlab(config: Config, ctx: Context) -> GitLab:
    token = ctx.env.get("GITLAB_TOKEN")
    project = config.delivery.gitlab.project or ctx.env.get("CI_PROJECT_PATH")
    url = config.delivery.gitlab.url or ctx.env.get("CI_SERVER_URL") or DEFAULT_URL
    if not token:
        raise StageStop(
            "deliver",
            "GITLAB_TOKEN is not set; not authorized to open a merge request",
            ["set GITLAB_TOKEN to a project access token with the api scope (Developer role)"],
        )
    if not project:
        raise StageStop(
            "deliver",
            "target project unknown",
            ["set delivery.gitlab.project in .posturanet.yml (group/name)"],
        )
    return GitLab(token, project, url)


def _github(config: Config, ctx: Context) -> GitHub:
    token = ctx.env.get("GITHUB_TOKEN") or ctx.env.get("GH_TOKEN")
    repo = config.delivery.github.repo or ctx.env.get("GITHUB_REPOSITORY")
    if not token:
        raise StageStop(
            "deliver",
            "GITHUB_TOKEN is not set; not authorized to open a PR",
            ["set GITHUB_TOKEN with contents:write and pull-requests:write"],
        )
    if not repo:
        raise StageStop(
            "deliver",
            "target repository unknown",
            ["set delivery.github.repo in .posturanet.yml (owner/name)"],
        )
    return GitHub(token, repo)


def _source_label(source: str) -> str:
    return {"vpc_flow_logs": "vpc flow logs", "flow_logs_file": "flow logs (file)"}.get(
        source, source
    )


def _evidence_rows(obs: Observations) -> list[str]:
    rows = []
    for item in sorted(obs.items, key=lambda i: -i.count)[:_MAX_DETAIL_ROWS]:
        pattern = describe(item.period, item.hours_histogram).replace("@", " at ")
        pattern = pattern.replace(":00Z", ":00 UTC")
        line = f"  {item.cidr:<18} {item.count:>7,} conns · {item.port}/{item.proto} · {pattern}"
        flags = []
        bucket, _ = place(item)
        if bucket == "not_kept":
            flags.append("not kept, likely a scanner")
        elif item.needs_review:
            flags.append("needs review")
        if bucket != "not_kept" and not is_internal(ipaddress.ip_network(item.cidr)):
            flags.append("external, review owner")
        if flags:
            line += "  ! " + ", ".join(flags)
        rows.append(line)
    extra = len(obs.items) - _MAX_DETAIL_ROWS
    if extra > 0:
        rows.append(f"  … {extra} more (see --format json)")
    return rows


_RULE_SWAP = (
    "apply: the rules are separate resources, so AWS may refuse new connections for a few "
    "seconds while Terraform swaps them"
)


def _unused_refs(diff: Diff) -> list[str]:
    """Variables and locals the fixed rules no longer read."""
    lines = [ln for f in diff.files for ln in f.unified_diff.splitlines()]
    was, now = (
        {m for ln in lines if ln.startswith(s) for m in _VALUE_REF.findall(ln)} for s in "-+"
    )
    gone = sorted(was - now)
    if not gone:
        return []
    return [
        f"the rule no longer reads {', '.join(gone)}: changing it, here or in another "
        "environment that uses this code, no longer changes this rule"
    ]


_VALUE_REF = re.compile(r"\b(?:var|local)\.[A-Za-z_][\w-]*")


def _unknowns(record: RunRecord, outside: list[NetRule]) -> list[str]:
    out: list[str] = []
    loc = record.location
    if loc is not None and not loc.owners:
        out.append("owner: no CODEOWNERS rule matches the file")
    if loc is not None and loc.drift is None and record.mode == "dry-run":
        out.append(_drift_unknown(loc.address))
    if outside:
        out.append(f"{len(outside)} contract source(s) were never allowed by the open rule")
    return out


def _preview(address: str) -> str:
    """The read-only preview behind the drift check, for the IaC that defines `address`."""
    if cdk.split_address(address):
        return "cdk synth and the deployed-template check"
    if pulumi.split_address(address):
        return "the same static checks (pulumi preview is not run)"
    return "the deployed-template check" if cfn.split_address(address) else "terraform plan"


def _drift_unknown(address: str) -> str:
    if cfn.split_address(address) or cdk.split_address(address):
        return "drift: not checked (needs cloudformation:GetTemplate, skipped in a dry run)"
    return "drift: not checked (needs terraform plan)"


def _skip_rest(record: RunRecord, *, after: str, summary: str) -> None:
    for name in STAGES[STAGES.index(after) + 1 :]:
        record.stages.append(StageResult(name=name, status=StageStatus.SKIPPED, summary=summary))
