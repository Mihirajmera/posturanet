"""Run PosturaNet on the real-world corpus: Checkov findings in public Terraform repos.

    python -m bench.wild.run --checkov PATH [--limit N] [--validate]

For each repo in `manifest.json`, pinned to its commit:
1. Clone it into a temporary directory (deleted afterwards; no code is kept or published).
2. Run Checkov with the checks PosturaNet maps to its three evidence-backed fixes: security
   groups (CKV_AWS_24 SSH, CKV_AWS_25 RDP), S3 Block Public Access (CKV_AWS_53..56) and IAM
   wildcards (CKV_AWS_62).
3. For each failed check, run PosturaNet's real pipeline (`run_fix`, check mode) on the one
   finding, with the module directory the scanner named as the Terraform root, and with
   synthetic inputs where a real account would supply them:
   - **state**: one resource at the scanner's address, as written in the code (no drift);
   - **evidence**: two private sources using the group's open ports every day for 90 days; an
     S3 bucket that is not public and is read by one app role; an IAM policy whose last-accessed
     data shows one used action.
   Terraform is a provider-less double: `init`, `validate` and `plan` can't run on a stranger's
   repo without its backend and credentials. The plan is read from the patched HCL.
4. Check the fix PosturaNet produced with the real `terraform fmt -check`, and with
   `--validate` also `terraform init -backend=false && terraform validate` before and after
   (this downloads providers, so it runs in the dispatch-only CI job).

Measured per finding: located (and whether the file and line match Checkov's), fix produced,
fix passes fmt (and validate), stopped with a reason (grouped), and crashed (an exception
inside PosturaNet). Results go to `results.json` (totals only, no repo names; the per-finding
detail with repo names stays in a local file that is not committed).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import traceback
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from bench.cases import END
from posturanet.configfix.hcl_attrs import ABSENT, BLOCK, Unsupported, lookup, resource_block
from posturanet.errors import PosturaNetError, StageStop
from posturanet.evidence import FileSource
from posturanet.iamfix import load_document
from posturanet.ingest.iac import checkov_document, checkov_items
from posturanet.locate.hcl_index import find_resource_block
from posturanet.models.config import load_config
from posturanet.pipeline import Context, run_fix
from posturanet.s3fix import FLAG_NAMES
from posturanet.synth.sg_rules import Rule, parse_security_group
from posturanet.validate.tf import TfResult

HERE = Path(__file__).resolve().parent
MANIFEST = HERE / "manifest.json"
RESULTS = HERE / "results.json"
DETAIL = HERE / "detail.local.json"  # per finding, with repo names: .gitignored, never published
CHECKS = {
    "CKV_AWS_24": "security group",
    "CKV_AWS_25": "security group",
    "CKV_AWS_53": "s3",
    "CKV_AWS_54": "s3",
    "CKV_AWS_55": "s3",
    "CKV_AWS_56": "s3",
    "CKV_AWS_62": "iam",
}
ACCOUNT = "123456789012"
_HEADER = re.compile(r'^\s*resource\s+"(aws_[a-z0-9_]+)"\s+"([^"]+)"', re.MULTILINE)


@dataclass
class Row:
    repo: str
    check: str
    family: str
    address: str
    file: str
    line: int
    outcome: str = ""  # FIXED, STOPPED, CRASHED, SKIPPED
    located: bool = False
    locate_matches: bool | None = None
    stage: str = ""
    reason: str = ""
    fmt_ok: bool | None = None
    fmt_before: bool | None = None  # the same files before the fix
    validate_before: bool | None = None
    validate_after: bool | None = None
    extra: dict[str, Any] = field(default_factory=dict)


# --- the provider-less Terraform double


def _values(root: Path) -> dict[str, Any]:
    """What a plan would read for the resource types the three fixes touch, from the HCL."""
    out: dict[str, Any] = {}
    for tf in sorted(root.glob("*.tf")):
        text = tf.read_text(encoding="utf-8", errors="replace")
        for m in _HEADER.finditer(text):
            rtype, name = m.groups()
            line = text.count("\n", 0, m.start()) + 1
            address = f"{rtype}.{name}"
            try:
                if rtype == "aws_security_group":
                    sg = parse_security_group(tf, line, rtype, name, separate_rules_ok=True)
                    out[address] = {"ingress": _ingress(sg.rules())}
                elif rtype == "aws_s3_bucket_public_access_block":
                    out[address] = {
                        f: (None if (v := lookup(text, line, f)) in (ABSENT, BLOCK) else v)
                        for f in FLAG_NAMES
                    }
                elif rtype == "aws_iam_policy":
                    doc = load_document(root, tf, line)
                    stmts = [
                        {"Effect": s.effect, "Action": s.actions, "Resource": s.resources}
                        for s in doc.statements
                    ]
                    out[address] = {
                        "policy": json.dumps({"Version": "2012-10-17", "Statement": stmts})
                    }
            except (StageStop, Unsupported, ValueError):
                continue
    return out


def _ingress(rules: list[Rule]) -> list[dict[str, Any]]:
    return [
        {
            "cidr_blocks": [] if ":" in r.cidr else [r.cidr],
            "ipv6_cidr_blocks": [r.cidr] if ":" in r.cidr else [],
            "from_port": r.from_port,
            "to_port": r.to_port,
            "protocol": r.proto,
            "description": "",
            "prefix_list_ids": [],
            "security_groups": [],
            "self": False,
        }
        for r in rules
    ]


class WildTerraform:
    """Plans by diffing the HCL of the original root against the patched one."""

    def __init__(self, original: Path) -> None:
        self.before = _values(original)

    def available(self) -> bool:
        return True

    def fmt_check(self, workdir: Path, files: list[str]) -> TfResult:
        return TfResult(True, "")  # the real fmt check runs after, on the produced fix

    def init(self, workdir: Path, *, backend: bool) -> TfResult:
        return TfResult(True, "")

    def validate(self, workdir: Path) -> TfResult:
        return TfResult(True, "")

    def plan_json(self, workdir: Path, state: Path | None) -> tuple[TfResult, dict[str, Any]]:
        after = _values(workdir)
        changes = []
        for address in sorted({*self.before, *after}):
            b, a = self.before.get(address), after.get(address)
            if a == b:
                continue
            actions = ["create"] if b is None else ["delete"] if a is None else ["update"]
            changes.append(
                {
                    "address": address,
                    "mode": "managed",
                    "type": address.split(".")[0],
                    "change": {"actions": actions, "before": b, "after": a},
                }
            )
        return TfResult(True, ""), {"format_version": "1.2", "resource_changes": changes}


# --- synthetic state and evidence


def _state(*resources: tuple[str, str, dict[str, Any]]) -> dict[str, Any]:
    return {
        "version": 4,
        "terraform_version": "1.9.8",
        "resources": [
            {
                "mode": "managed",
                "type": rtype,
                "name": name,
                "provider": 'provider["registry.terraform.io/hashicorp/aws"]',
                "instances": [{"attributes": attrs}],
            }
            for rtype, name, attrs in resources
        ],
    }


def block_text(text: str, line: int) -> slice:
    blk = resource_block(text.replace("\r\n", "\n"), line)
    return slice(blk.open, blk.end)


def _bucket_name(text: str, line: int, name: str) -> str:
    try:
        v = lookup(text, line, "bucket")
    except Unsupported:
        v = ABSENT
    return v if isinstance(v, str) and v else f"bench-wild-{name}".lower().replace("_", "-")[:63]


def synthesize(row: Row, root: Path, work: Path) -> tuple[Path, Path]:
    """(state file, evidence file) for the finding's resource, written under `work`."""
    rtype, name = row.address.split(".")[-2:]
    block = find_resource_block(root, rtype, name)
    assert block is not None
    text = block.file.read_text(encoding="utf-8", errors="replace")
    evidence: dict[str, Any]
    resources: list[tuple[str, str, dict[str, Any]]] = []
    if rtype == "aws_s3_bucket_public_access_block":
        # the block names its bucket; the bucket resource is in state too
        ref = re.search(
            r"aws_s3_bucket\.([A-Za-z0-9_-]+)\.(?:id|bucket)", text[block_text(text, block.line)]
        )
        if ref is not None and (b := find_resource_block(root, "aws_s3_bucket", ref.group(1))):
            btext = b.file.read_text(encoding="utf-8", errors="replace")
            bucket = _bucket_name(btext, b.line, ref.group(1))
            resources.append(
                (
                    "aws_s3_bucket",
                    ref.group(1),
                    {"id": bucket, "bucket": bucket, "arn": f"arn:aws:s3:::{bucket}"},
                )
            )
    if rtype == "aws_security_group":
        sg = parse_security_group(block.file, block.line, rtype, name, separate_rules_ok=True)
        rules = sg.rules()
        attrs: dict[str, Any] = {"id": "sg-0b0b0b0b0b0b0a001", "ingress": _ingress(rules)}
        ports = sorted({r.from_port for r in rules if r.from_port == r.to_port}) or [22]
        evidence = _flows(ports)
    elif rtype in ("aws_s3_bucket", "aws_s3_bucket_public_access_block"):
        bucket = resources[0][2]["bucket"] if resources else _bucket_name(text, block.line, name)
        attrs = {"id": bucket, "bucket": bucket, "arn": f"arn:aws:s3:::{bucket}"}
        evidence = _s3(bucket)
    else:
        arn = f"arn:aws:iam::{ACCOUNT}:policy/{name}"
        attrs = {"id": arn, "arn": arn, "name": name}
        evidence = _iam(arn)
    state = work / "state.json"
    state.write_text(json.dumps(_state((rtype, name, attrs), *resources)), encoding="utf-8")
    ev = work / "evidence.json"
    ev.write_text(json.dumps(evidence), encoding="utf-8")
    return state, ev


def _flows(ports: list[int]) -> dict[str, Any]:
    from datetime import timedelta

    start = END - timedelta(days=90)
    records = [
        {
            "srcAddr": src,
            "dstPort": str(port),
            "protocol": "6",
            "hour": (start + timedelta(days=d, hours=9)).strftime("%Y-%m-%d %H:00:00.000"),
            "n": "12",
            "bytes": "640000",
        }
        for src in ("10.0.4.12", "10.0.4.37")
        for port in ports
        for d in range(90)
    ]
    return {
        "_comment": "Synthetic wild-corpus evidence. RFC 1918 addresses only.",
        "enis": ["eni-0b0b0b0b0b0b00001"],
        "window": {
            "from": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "to": END.strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
        "missing_hours": [],
        "records": records,
    }


def _s3(bucket: str) -> dict[str, Any]:
    from datetime import timedelta

    days = [(END.date() - timedelta(days=d)).isoformat() for d in range(1, 91)]
    who = f"arn:aws:sts::{ACCOUNT}:assumed-role/app/i-0abc"
    return {
        "account": ACCOUNT,
        "window": {"from": days[-1], "to": END.date().isoformat()},
        "buckets": [
            {
                "name": bucket,
                "policy_public": False,
                "acl_public": False,
                "acls_enabled": False,
                "website": False,
                "logging": True,
                "missing_days": [],
                "requests": [
                    {
                        "requester": who,
                        "operation": "REST.GET.OBJECT",
                        "status": 200,
                        "day": d,
                        "n": 25,
                    }
                    for d in days
                ],
            }
        ],
        "cloudfront": [],
    }


def _iam(arn: str) -> dict[str, Any]:
    seen = (END.date()).isoformat()
    return {
        "policy_arn": arn,
        "created": "2024-01-10",
        "principals": ["role/app"],
        "services": [
            {
                "namespace": "ec2",
                "last_accessed": seen,
                "action_level": True,
                "actions": [{"name": "DescribeInstances", "last_accessed": seen}],
            }
        ],
    }


# --- one finding


def run_finding(row: Row, repo: Path, item: dict[str, Any], work: Path) -> None:
    root = (repo / row.file.lstrip("/\\")).parent
    rtype, name = row.address.split(".")[-2:]
    block = find_resource_block(root, rtype, name)
    if block is None:
        row.outcome, row.stage, row.reason = (
            "STOPPED",
            "locate",
            "resource not found in the directory",
        )
        return
    row.located = True
    row.locate_matches = block.file.resolve() == (repo / row.file.lstrip("/\\")).resolve() and (
        block.line == row.line
    )
    # PosturaNet sees the module directory as the repo, with its own config
    sub = work / "root"
    sub.mkdir()
    for tf in root.glob("*.tf"):  # the root module's own files; nothing else is needed
        shutil.copy2(tf, sub / tf.name)
    (sub / ".posturanet.yml").write_text("version: 1\n", encoding="utf-8")
    finding = work / "finding.json"
    doc = checkov_document(item)
    for r in doc["results"]["failed_checks"]:
        r["resource"] = f"{rtype}.{name}"  # module prefix dropped: the module dir is the root
    finding.write_text(json.dumps(doc), encoding="utf-8")
    if rtype == "aws_s3_bucket_public_access_block" and not re.search(
        r"aws_s3_bucket\.[A-Za-z0-9_-]+(?:\[[^\]]*\])?\.(?:id|bucket)",
        block.file.read_text(encoding="utf-8", errors="replace")[
            block_text(block.file.read_text(encoding="utf-8", errors="replace"), block.line)
        ],
    ):
        row.outcome = "SKIPPED"
        row.reason = (
            "harness: the block's bucket isn't a direct aws_s3_bucket reference, so no state"
        )
        return
    state, ev = synthesize(row, sub, work)
    config, _ = load_config(sub)
    ctx = Context(
        mode="check",
        state_path=state,
        evidence=FileSource(ev),
        terraform=WildTerraform(sub),
        clock=lambda: END,
    )
    record = run_fix(str(finding), sub, config, ctx)
    if record.result == "VALIDATED" and record.diff is not None and record.diff.files:
        row.outcome = "FIXED"
        row.fmt_before = _fmt_ok(
            sub, [fc.path for fc in record.diff.files if (sub / fc.path).is_file()]
        )
        for fc in record.diff.files:
            target = sub / fc.path
            target.write_text(fc.new_content, encoding="utf-8")
        row.fmt_ok = _fmt_ok(sub, [fc.path for fc in record.diff.files])
        return
    stop = next((s for s in record.stages if s.status.value in ("fail", "unknown")), None)
    row.outcome = "STOPPED"
    row.stage = stop.name if stop else record.result
    row.reason = (stop.summary if stop else record.result_detail) or record.result


def _fmt_ok(root: Path, files: list[str]) -> bool | None:
    if shutil.which("terraform") is None:
        return None
    out = subprocess.run(
        ["terraform", "fmt", "-check", "-no-color", *files],
        cwd=root,
        capture_output=True,
        check=False,
        timeout=60,
    )
    return out.returncode == 0


def _validate(root: Path) -> bool:
    env_dir = root / ".terraform"
    try:
        init = subprocess.run(
            ["terraform", "init", "-backend=false", "-input=false", "-no-color"],
            cwd=root,
            capture_output=True,
            check=False,
            timeout=300,
        )
        if init.returncode != 0:
            return False
        out = subprocess.run(
            ["terraform", "validate", "-no-color"],
            cwd=root,
            capture_output=True,
            timeout=120,
            check=False,
        )
        return out.returncode == 0
    finally:
        shutil.rmtree(env_dir, ignore_errors=True)


# --- reason grouping, so the report shows a handful of buckets, not hundreds of strings

_REASONS = [
    (r"not a literal|computed|isn't literal|interpolat|variable|var\.|local\.", "computed value"),
    (r"dynamic", "dynamic block"),
    (r"count|for_each|instances", "count / for_each"),
    (r"separate rule|aws_security_group_rule|ingress_rule", "rules in separate resources"),
    (r"evidence|flow log|access log|last-accessed|no data", "evidence"),
    (r"needs review|human|approve|contract", "needs a human"),
    (r"public|website|anonymous", "public use"),
    (r"PassRole|\*|admin|wildcard", "wildcard covers untracked actions"),
    (r"module", "module"),
]


def group_reason(reason: str) -> str:
    for pattern, label in _REASONS:
        if re.search(pattern, reason, re.IGNORECASE):
            return label
    return "other"


# --- the corpus


def _clone(repo: str, sha: str, dest: Path) -> bool:
    url = f"https://github.com/{repo}.git"
    steps = [
        ["git", "init", "-q", str(dest)],
        ["git", "-C", str(dest), "fetch", "-q", "--depth", "1", url, sha],
        ["git", "-C", str(dest), "-c", "core.longpaths=true", "checkout", "-q", "FETCH_HEAD"],
    ]
    for cmd in steps:
        if subprocess.run(cmd, capture_output=True, check=False, timeout=300).returncode != 0:
            return False
    return True


def _checkov(checkov: str, directory: Path) -> list[dict[str, Any]]:
    out = subprocess.run(
        [
            *shlex.split(checkov, posix=os.name != "nt"),
            "-d",
            str(directory),
            "--framework",
            "terraform",
            "-o",
            "json",
            "--quiet",
            "--compact",
            "--skip-download",
            "--check",
            ",".join(CHECKS),
        ],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        timeout=900,
    )
    try:
        doc = json.loads(out.stdout or "[]")
    except json.JSONDecodeError:
        return []
    return checkov_items(doc)


def run_repo(
    entry: dict[str, Any], checkov: str, validate: bool, cap: int, rows_raw: list[dict[str, Any]]
) -> tuple[str, list[Row]]:
    rows: list[Row] = []
    with tempfile.TemporaryDirectory(prefix="pn-wild-") as tmp:
        repo = Path(tmp) / "src"
        if not _clone(entry["repo"], entry["sha"], repo):
            return "clone failed", rows
        raw = [i for i in _checkov(checkov, repo) if i.get("check_id") in CHECKS]
        rows_raw.extend(raw)
        seen: set[tuple[str, str, str]] = set()
        items = []  # one finding per resource and fix (CKV_AWS_53..56 are all S3.8)
        for i in raw:
            key = (str(i.get("file_path")), str(i.get("resource")), CHECKS[i["check_id"]])
            if key not in seen:
                seen.add(key)
                items.append(i)
        for n, item in enumerate(items[:cap]):
            row = Row(
                repo=entry["repo"],
                check=item["check_id"],
                family=CHECKS[item["check_id"]],
                address=str(item.get("resource", "")),
                file=str(item.get("file_path", "")),
                line=int((item.get("file_line_range") or [0])[0]),
            )
            rows.append(row)
            if not re.fullmatch(r"(module\.[^.]+\.)*aws_[a-z0-9_]+\.[A-Za-z0-9_-]+", row.address):
                row.outcome, row.reason = "SKIPPED", "scanner address is not a plain resource"
                continue
            with tempfile.TemporaryDirectory(prefix="pn-wild-f-") as wtmp:
                try:
                    run_finding(row, repo, item, Path(wtmp))
                except PosturaNetError as exc:
                    row.outcome, row.reason = "STOPPED", str(exc)
                except Exception as exc:  # noqa: BLE001 - a crash is a result here
                    row.outcome = "CRASHED"
                    row.reason = f"{type(exc).__name__}: {exc}"[:300]
                    row.extra["trace"] = traceback.format_exc()[-2000:]
                if validate and row.outcome == "FIXED":
                    row.validate_after = _validate(Path(wtmp) / "root")
            print(
                f"  {entry['repo']} #{n} {row.check} {row.outcome} {row.reason[:80]}",
                file=sys.stderr,
            )
        if validate and any(r.outcome == "FIXED" for r in rows):
            for r in rows:
                if r.outcome == "FIXED":
                    r.validate_before = _validate((repo / r.file.lstrip("/\\")).parent)
        return ("no supported findings" if not items else "scanned"), rows


def totals(status: Counter[str], rows: list[Row]) -> dict[str, Any]:
    fixed = [r for r in rows if r.outcome == "FIXED"]
    stopped = [r for r in rows if r.outcome == "STOPPED"]
    by_family: dict[str, Any] = {}
    for fam in sorted({r.family for r in rows}):
        rs = [r for r in rows if r.family == fam]
        by_family[fam] = dict(Counter(r.outcome for r in rs))
    both = [r for r in fixed if r.validate_before is True]
    return {
        "repos": dict(status),
        "findings": len(rows),
        "outcomes": dict(Counter(r.outcome for r in rows)),
        "by_family": by_family,
        "located": sum(r.located for r in rows),
        "locate_mismatches": sum(r.locate_matches is False for r in rows),
        "fixed": len(fixed),
        "fixed_fmt_ok": sum(r.fmt_ok is True for r in fixed),
        "fixed_fmt_ok_before": sum(r.fmt_before is True for r in fixed),
        "fmt_broken_by_fix": sum(r.fmt_before is True and r.fmt_ok is False for r in fixed),
        "fixed_fmt_checked": sum(r.fmt_ok is not None for r in fixed),
        "validate": {
            "ran": any(r.validate_after is not None for r in fixed),
            "valid_before": len(both),
            "still_valid_after": sum(r.validate_after is True for r in both),
        },
        "stopped_by_stage": dict(Counter(r.stage or "ingest" for r in stopped)),
        "stopped_by_reason": dict(Counter(group_reason(r.reason) for r in stopped)),
        "crashed": sum(r.outcome == "CRASHED" for r in rows),
        "skipped": sum(r.outcome == "SKIPPED" for r in rows),
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m bench.wild.run")
    ap.add_argument("--checkov", default="checkov", help='command, e.g. "python -m checkov.main"')
    ap.add_argument("--limit", type=int, default=0, help="only the first N repos")
    ap.add_argument("--per-repo", type=int, default=25, help="at most N findings per repo")
    ap.add_argument("--validate", action="store_true", help="terraform init/validate (network)")
    ap.add_argument("--manifest", type=Path, default=MANIFEST)
    ap.add_argument("--jobs", type=int, default=4, help="repos in parallel")
    args = ap.parse_args(argv)
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    entries = manifest["repos"][: args.limit or None]
    status: Counter[str] = Counter()
    rows: list[Row] = []
    raw: list[dict[str, Any]] = []

    def one(entry: dict[str, Any]) -> tuple[str, list[Row]]:
        try:
            return run_repo(entry, args.checkov, args.validate, args.per_repo, raw)
        except subprocess.TimeoutExpired:
            return "timed out", []

    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        for i, (state, got) in enumerate(pool.map(one, entries), 1):
            print(f"[{i}/{len(entries)}] {state}", file=sys.stderr)
            status[state] += 1
            rows += got
    data = {
        "manifest_selected_at": manifest["selected_at"],
        "repos_run": len(entries),
        "per_repo_cap": args.per_repo,
        "checkov_failed_checks": len(raw),
        "checkov_failed_by_check": dict(sorted(Counter(str(i["check_id"]) for i in raw).items())),
        **totals(status, rows),
    }
    RESULTS.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    DETAIL.write_text(json.dumps([asdict(r) for r in rows], indent=1) + "\n", encoding="utf-8")
    print(json.dumps(data, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
