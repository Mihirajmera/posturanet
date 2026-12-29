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
import ipaddress
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import traceback
from collections import Counter
from collections.abc import Callable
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
from posturanet.locate.modules import Values, read_tree
from posturanet.models.config import load_config
from posturanet.pipeline import Context, run_fix
from posturanet.s3fix import FLAG_NAMES
from posturanet.synth.rule_resources import _literal_rules, rule_side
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
_CLIENTS = [ipaddress.ip_network(f"{ip}/32") for ip in ("10.0.4.12", "10.0.4.37")]
_INDEX = re.compile(r'\[(\d+|"[^"\\]*")\]$')
SG_ID = "sg-0b0b0b0b0b0b0a001"
_RULES = ("aws_security_group_rule", "aws_vpc_security_group_ingress_rule")
_HEADER = re.compile(r'^\s*resource\s+"(aws_[a-z0-9_]+)"\s+"([^"]+)"', re.MULTILINE)


@dataclass
class Row:
    repo: str
    check: str
    family: str
    address: str
    file: str
    line: int
    index: str = ""  # the count / for_each instance the scanner named
    outcome: str = ""  # FIXED, STOPPED, CRASHED, SKIPPED
    located: bool = False
    locate_matches: bool | None = None
    stage: str = ""
    reason: str = ""
    fmt_ok: bool | None = None
    fmt_before: bool | None = None  # the same files before the fix
    rescan_ok: bool | None = None  # Checkov no longer reports the finding on the patched code
    validate_before: bool | None = None
    validate_after: bool | None = None
    extra: dict[str, Any] = field(default_factory=dict)


# --- the provider-less Terraform double


def _values(root: Path) -> dict[str, Any]:
    """What a plan would read for the resource types the three fixes touch, from the HCL."""
    out: dict[str, Any] = {}
    expand = _defaults(root)
    for tf in sorted(root.glob("*.tf")):
        text = tf.read_text(encoding="utf-8", errors="replace")
        for m in _HEADER.finditer(text):
            rtype, name = m.groups()
            line = text.count("\n", 0, m.start()) + 1
            address = f"{rtype}.{name}"
            try:
                if rtype == "aws_security_group":
                    sg = parse_security_group(tf, line, rtype, name, expand)
                    out[address] = {"id": f"sg-{name}", "ingress": _ingress(sg.rules())}
                elif rtype in _RULES:
                    out[address] = _rule_values(rtype, text, line, expand)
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


def _defaults(root: Path) -> Callable[[str], str]:
    """Variables and locals as a plan of this directory alone reads them."""
    tree = read_tree(root, root)
    return Values(tree, tree.instances[0]).expand


def _rule_values(rtype: str, text: str, line: int, expand: Callable[[str], str]) -> dict[str, Any]:
    """A separate ingress rule as the provider reports it, on the group it names."""
    group = {"security_group_id": f"sg-{owner_name(rtype, text, line)}"}
    rules = _literal_rules(text, line, rtype, expand)
    if not rules:
        raise ValueError("not an ingress rule from literal address ranges")
    if rtype == "aws_security_group_rule":
        entries = _ingress(rules)
        merged = {k: sum((e[k] for e in entries), []) for k in ("cidr_blocks", "ipv6_cidr_blocks")}
        return {**entries[0], **merged, **group, "type": "ingress"}
    (r,) = rules
    ports = {"from_port": r.from_port, "to_port": r.to_port, "ip_protocol": r.proto}
    return {"cidr_ipv6" if ":" in r.cidr else "cidr_ipv4": r.cidr, **ports, **group}


def _live(values: dict[str, Any], address: str) -> dict[str, Any]:
    """A group as AWS shows it: its inline rules and its separate ones."""
    group = values[address]
    ingress = list(group["ingress"])
    for a, v in values.items():
        if a.split(".")[0] in _RULES and v["security_group_id"] == group["id"]:
            rules = rule_side({"type": a.split(".")[0], "change": {"before": v}}, "before")
            ingress += _ingress(rules)
    return {**group, "ingress": ingress}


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

    def __init__(self, original: Path, indexed: str = "") -> None:
        self.indexed = indexed  # the finding's own address when it has a count / for_each index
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
            if address.startswith("aws_security_group_rule.") and b and a:
                actions = ["delete", "create"]  # its sources can't change in place
            changes.append(
                {
                    "address": self.indexed if _INDEX.sub("", self.indexed) == address else address,
                    "mode": "managed",
                    "type": address.split(".")[0],
                    "change": {"actions": actions, "before": b, "after": a},
                }
            )
        for address, value in self.before.items():  # unchanged groups with separate rules
            if address.split(".")[0] == "aws_security_group" and value == after.get(address):
                live = _live(self.before, address)
                if live != value:
                    same = {"actions": ["no-op"], "before": live, "after": live}
                    kind = {"mode": "managed", "type": "aws_security_group"}
                    changes.append({"address": address, **kind, "change": same})
        return TfResult(True, ""), {"format_version": "1.2", "resource_changes": changes}


# --- synthetic state and evidence


def _state(index: str, *resources: tuple[str, str, dict[str, Any]]) -> dict[str, Any]:
    """`index` is the finding's own instance, `0` or `"key"`; it belongs to the first resource."""
    key = {"index_key": json.loads(index)} if index else {}
    return {
        "version": 4,
        "terraform_version": "1.9.8",
        "resources": [
            {
                "mode": "managed",
                "type": rtype,
                "name": name,
                "provider": 'provider["registry.terraform.io/hashicorp/aws"]',
                "instances": [{**(key if n == 0 else {}), "attributes": attrs}],
            }
            for n, (rtype, name, attrs) in enumerate(resources)
        ],
    }


# Findings on these name another resource: the fix acts on that one, so it's in state too.
_OWNER = {
    "aws_s3_bucket_public_access_block": ("bucket", "aws_s3_bucket", "id|bucket"),
    "aws_security_group_rule": ("security_group_id", "aws_security_group", "id"),
    "aws_vpc_security_group_ingress_rule": ("security_group_id", "aws_security_group", "id"),
}


def owner_name(rtype: str, text: str, line: int) -> str | None:
    """The bucket or group a block refers to directly, e.g. `aws_security_group.web.id`."""
    attr, owner, refs = _OWNER[rtype]
    blk = resource_block(text.replace("\r\n", "\n"), line)
    m = re.search(
        rf"^\s*{attr}\s*=\s*\"?(?:\$\{{)?\s*{owner}\.([A-Za-z0-9_-]+)(?:\[[^\]]*\])?\.(?:{refs})\b",
        text.replace("\r\n", "\n")[blk.open : blk.end],
        re.MULTILINE,
    )
    return m.group(1) if m else None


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
    attrs: dict[str, Any]
    resources: list[tuple[str, str, dict[str, Any]]] = []
    owner = owner_name(rtype, text, block.line) if rtype in _OWNER else None
    if rtype == "aws_s3_bucket_public_access_block" and owner is not None:
        bucket = f"bench-wild-{owner}".lower().replace("_", "-")[:63]
        if b := find_resource_block(root, "aws_s3_bucket", owner):
            btext = b.file.read_text(encoding="utf-8", errors="replace")
            bucket = _bucket_name(btext, b.line, owner)
        attrs = {"id": bucket, "bucket": bucket, "arn": f"arn:aws:s3:::{bucket}"}
        resources.append(("aws_s3_bucket", owner, attrs))
    if rtype == "aws_security_group":
        try:
            sg = parse_security_group(block.file, block.line, rtype, name, _defaults(root))
            rules = sg.rules()
        except (StageStop, Unsupported):
            rules = []  # unreadable here too: PosturaNet has to say so itself
        attrs = {"id": SG_ID, "ingress": _ingress(rules)}
        evidence = _flows(_observed_ports(rules, _finding_port(row)))
    elif rtype in _RULES:
        assert owner is not None
        attrs = {"id": "sgr-0b0b0b0b0b0b0a002", "security_group_id": SG_ID}
        resources.append(("aws_security_group", owner, {"id": SG_ID, "ingress": []}))
        evidence = _flows([_finding_port(row)])
    elif rtype in ("aws_s3_bucket", "aws_s3_bucket_public_access_block"):
        bucket = resources[0][2]["bucket"] if resources else _bucket_name(text, block.line, name)
        attrs = {"id": bucket, "bucket": bucket, "arn": f"arn:aws:s3:::{bucket}"}
        evidence = _s3(bucket)
    else:
        arn = f"arn:aws:iam::{ACCOUNT}:policy/{name}"
        attrs = {"id": arn, "arn": arn, "name": name}
        evidence = _iam(arn)
    state = work / "state.json"
    state.write_text(
        json.dumps(_state(row.index, (rtype, name, attrs), *resources)), encoding="utf-8"
    )
    ev = work / "evidence.json"
    ev.write_text(json.dumps(evidence), encoding="utf-8")
    return state, ev


def _finding_port(row: Row) -> int:
    return 3389 if row.check == "CKV_AWS_25" else 22


def _observed_ports(rules: list[Rule], finding_port: int) -> list[int]:
    """TCP ports the two synthetic clients can use today: flow logs can't show an accepted
    connection that the current rules refuse."""
    single = {r.from_port for r in rules if r.from_port == r.to_port and r.from_port > 0}
    return sorted(
        p
        for p in single | {finding_port}
        if all(any(r.admits(net, p, "tcp") for r in rules) for net in _CLIENTS)
    )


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
        for src in (str(net.network_address) for net in _CLIENTS)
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

_TERRAFORM = (".tf", ".tfvars", ".tf.json", ".tfvars.json", ".tofu")
_PIPELINE = threading.Lock()  # Z3's global context isn't thread-safe; clones and scans run apart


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
    # PosturaNet sees the repo's Terraform, with the finding's directory as the root module, so
    # a tfvars file or another caller that can change a value is in view.
    full = work / "repo"
    rel = root.relative_to(repo)
    for src in repo.rglob("*"):
        inside = src.relative_to(repo)
        hidden = any(part.startswith(".") for part in inside.parts[:-1]) and src.parent != root
        if hidden or not src.name.endswith(_TERRAFORM) or src.is_symlink() or not src.is_file():
            continue
        # shortcut: Windows caps a path at 260 characters; a deeper file elsewhere in the repo
        # is left out of the copy, drop this if the corpus only runs on Linux
        if os.name == "nt" and len(str(inside)) > 200 and src.parent != root:
            continue
        (full / inside).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, full / inside)
    sub = full / rel
    config_file = json.dumps({"version": 1, "terraform": {"root": rel.as_posix()}})
    (full / ".posturanet.yml").write_text(config_file, encoding="utf-8")
    # module prefix dropped: the module dir is the root
    address = f"{rtype}.{name}" + (f"[{row.index}]" if row.index else "")
    finding = work / "finding.json"
    doc = checkov_document(item)
    for r in doc["results"]["failed_checks"]:
        r["resource"] = address
    finding.write_text(json.dumps(doc), encoding="utf-8")
    text = block.file.read_text(encoding="utf-8", errors="replace")
    if rtype in _OWNER and owner_name(rtype, text, block.line) is None:
        row.outcome = "SKIPPED"
        row.reason = f"harness: no direct {_OWNER[rtype][1]} reference, so no state to build"
        return
    state, ev = synthesize(row, sub, work)
    config, _ = load_config(full)
    ctx = Context(
        mode="check",
        state_path=state,
        evidence=FileSource(ev),
        terraform=WildTerraform(sub, address),
        clock=lambda: END,
    )
    with _PIPELINE:
        record = run_fix(str(finding), full, config, ctx)
    if (loc := record.location) is not None:
        row.located = True
        if (
            _INDEX.sub("", loc.address) == f"{rtype}.{name}"
        ):  # else the fix acts on the group or bucket it names
            row.locate_matches = (Path(loc.file).name, loc.line) == (
                Path(row.file.replace("\\", "/")).name,
                row.line,
            )
    if record.result == "VALIDATED" and record.diff is not None and record.diff.files:
        row.outcome = "FIXED"
        if row.locate_matches is None:  # located by its bucket: the edit is what must match
            changed = {Path(fc.path).name for fc in record.diff.files}
            row.locate_matches = Path(row.file.replace("\\", "/")).name in changed
        row.fmt_before = _fmt_ok(
            full, [fc.path for fc in record.diff.files if (full / fc.path).is_file()]
        )
        for fc in record.diff.files:
            target = full / fc.path
            target.write_text(fc.new_content, encoding="utf-8", newline="")  # keeps CRLF as is
        row.fmt_ok = _fmt_ok(full, [fc.path for fc in record.diff.files])
        (work / "root").mkdir()  # the patched module, for the rescan and `terraform validate`
        for tf in sub.glob("*.tf"):
            shutil.copy2(tf, work / "root" / tf.name)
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
        timeout=300,
    )
    return out.returncode == 0


_INIT = threading.Lock()  # terraform's plugin cache isn't safe for two inits at once
# Only HashiCorp's own signed providers may run: a corpus repo can name any provider it likes.
_CLI_CONFIG = """provider_installation {
  direct {
    include = ["registry.terraform.io/hashicorp/*"]
  }
}
"""


def _terraform(root: Path, data: Path, *args: str) -> bool:
    """Terraform in `root` with its data kept in `data`, without AWS credentials."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(("AWS_", "TF_VAR_"))}
    data.mkdir(parents=True, exist_ok=True)
    rc = data / "cli.tfrc"
    rc.write_text(_CLI_CONFIG, encoding="utf-8")
    env |= {
        "TF_CLI_CONFIG_FILE": str(rc),
        "TF_DATA_DIR": str(data / "d"),
        "TF_PLUGIN_CACHE_MAY_BREAK_DEPENDENCY_LOCK_FILE": "1",
    }
    try:
        return (
            subprocess.run(
                ["terraform", *args, "-no-color"],
                cwd=root,
                capture_output=True,
                check=False,
                timeout=600,
                env=env,
            ).returncode
            == 0
        )
    except subprocess.TimeoutExpired:
        return False


def _validate(root: Path, data: Path, *, init: bool) -> bool:
    if init:
        with _INIT:
            if not _terraform(root, data, "init", "-backend=false", "-input=false"):
                return False
    return _terraform(root, data, "validate")


def _validate_fix(
    row: Row, module: Path, patched: Path, data: Path, before: dict[Path, bool]
) -> None:
    """Validate the module where it sits in its repo, before and after the fix's files. One
    `init` per module: a fix never changes providers or modules."""
    data = data / str(len(before) if module not in before else list(before).index(module))
    if module not in before:
        before[module] = _validate(module, data, init=True)
    row.validate_before = before[module]
    if not row.validate_before:
        return
    old = {tf.name: tf.read_bytes() for tf in module.glob("*.tf")}
    try:
        for tf in patched.glob("*.tf"):
            shutil.copy2(tf, module / tf.name)
        row.validate_after = _validate(module, data, init=False)
    finally:
        for tf in module.glob("*.tf"):
            tf.unlink()
        for name, content in old.items():
            (module / name).write_bytes(content)


# --- reason grouping, so the report shows a handful of buckets, not hundreds of strings

_REASONS = [
    (
        r"in the Terraform state as aws_iam_policy",
        "inline IAM policy (only aws_iam_policy is fixed)",
    ),
    (r"blocker\(s\)", "IAM: a person must decide what full admin was for"),
    (r"is declared \d+ times|appears more than once", "resource declared more than once"),
    (r"not found in", "resource not declared in that directory"),
    (
        r"also has rules in|separate rule|names the group by index|group it belongs to",
        "group with rules in separate resources",
    ),
    (r"dynamic", "dynamic block"),
    (r"no ingress block open|sets its rules as a list", "open rule not written as an ingress block"),
    (r"no literal Effect|no Allow statement", "IAM statement not readable as an Allow"),
    (
        r"not a literal|aren't literal|expression|computed|interpolat|var\.|local\.",
        "value from a variable or expression",
    ),
    (
        r"\w+ FAIL\b",
        "PosturaNet's own validation failed",
    ),
    (r"evidence|flow log|access log|last-accessed|no data", "evidence"),
]


def group_reason(reason: str) -> str:
    for pattern, label in _REASONS:
        if re.search(pattern, reason, re.IGNORECASE):
            return label
    return "other"


# --- the corpus


def _git(dest: Path, *args: str) -> bool:
    cmd = ["git", "-C", str(dest), "-c", "core.longpaths=true", *args]
    try:
        return subprocess.run(cmd, capture_output=True, check=False, timeout=600).returncode == 0
    except subprocess.TimeoutExpired:
        return False


def _clone(repo: str, sha: str, dest: Path) -> bool:
    """The pinned commit's Terraform files only; blobs outside them are never downloaded."""
    dest.mkdir()
    return (
        _git(dest, "init", "-q")
        and _git(dest, "remote", "add", "origin", f"https://github.com/{repo}.git")
        and _git(dest, "sparse-checkout", "set", "--no-cone", *(f"*{s}" for s in _TERRAFORM))
        and _git(dest, "fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", sha)
        and _git(dest, "checkout", "-q", "FETCH_HEAD")
    )


class ScanFailed(Exception):
    """Checkov gave no readable output. Counted on its own, never as "no findings"."""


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
        env={**os.environ, "PYTHONUTF8": "1"},  # Checkov reads files in the locale's encoding
    )
    try:
        doc = json.loads(out.stdout)
    except json.JSONDecodeError as exc:
        raise ScanFailed(out.stderr[-300:]) from exc
    return checkov_items(doc)


def _rescan(checkov: str, fixed: Path, rows: list[Row]) -> None:
    """Scan every patched module again: the finding (all its checks) must be gone, and nothing
    new may fail, such as a rule the fix added next to the first (`<name>_2`). The same
    files before the fix are scanned too; if Checkov doesn't flag those on their own (the value
    comes from a caller), the recheck proves nothing and stays None."""
    if not fixed.is_dir():
        return
    failing = {
        (
            re.split(r"[/\\]", str(i["file_path"]).lstrip("/\\"))[0],
            _INDEX.sub("", i["resource"]),
            i["check_id"],
        )
        for i in _checkov(checkov, fixed)
    }
    for n, row in enumerate(rows):
        if row.outcome != "FIXED":
            continue
        name = ".".join(row.address.split(".")[-2:])
        checks = [c for c in CHECKS if c == row.check or (row.family == "s3" == CHECKS[c])]
        before = {(res, c) for where, res, c in failing if where == f"{n}-before"}
        after = {(res, c) for where, res, c in failing if where == str(n)}
        found = {(name, c) for c in checks} & before
        if found:
            row.rescan_ok = not found & after and after <= before


def run_repo(
    entry: dict[str, Any], checkov: str, validate: bool, cap: int, rows_raw: list[dict[str, Any]]
) -> tuple[str, list[Row]]:
    rows: list[Row] = []
    with tempfile.TemporaryDirectory(prefix="w", ignore_cleanup_errors=True) as tmp:
        # a new directory per try: git's read-only files can't always be removed on Windows
        tries = (Path(tmp) / f"s{n}" for n in range(3))
        repo = next((d for d in tries if _clone(entry["repo"], entry["sha"], d)), None)
        if repo is None:
            return "clone failed", rows
        raw = [i for i in _checkov(checkov, repo) if i.get("check_id") in CHECKS]
        rows_raw.extend(raw)
        seen: set[tuple[str, str, str]] = set()
        valid_before: dict[Path, bool] = {}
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
            if m := _INDEX.search(row.address):
                row.address, row.index = row.address[: m.start()], m.group(1)
            if not re.fullmatch(r"(module\.[^.]+\.)*aws_[a-z0-9_]+\.[A-Za-z0-9_-]+", row.address):
                row.outcome, row.reason = "SKIPPED", "scanner address is not a plain resource"
                continue
            with tempfile.TemporaryDirectory(prefix="f") as wtmp:
                try:
                    run_finding(row, repo, item, Path(wtmp))
                except PosturaNetError as exc:
                    row.outcome, row.reason = "STOPPED", str(exc)
                except Exception as exc:  # noqa: BLE001 - a crash is a result here
                    row.outcome = "CRASHED"
                    row.reason = f"{type(exc).__name__}: {exc}"[:300]
                    row.extra["trace"] = traceback.format_exc()[-2000:]
                if row.outcome == "FIXED":
                    shutil.copytree(Path(wtmp) / "root", Path(tmp) / "fixed" / str(n))
                    before = Path(tmp) / "fixed" / f"{n}-before"
                    before.mkdir()
                    for tf in (repo / row.file.lstrip("/\\")).parent.glob("*.tf"):
                        shutil.copy2(tf, before / tf.name)
                if validate and row.outcome == "FIXED":
                    # a module may read other files (templates, policies) when it validates
                    _git(repo, "sparse-checkout", "disable")
                    _validate_fix(
                        row,
                        (repo / row.file.lstrip("/\\")).parent,
                        Path(wtmp) / "root",
                        Path(tmp) / "tfdata",
                        valid_before,
                    )
            print(
                f"  {entry['repo']} #{n} {row.check} {row.outcome} {row.reason[:80]}",
                file=sys.stderr,
            )
        for last in (False, True):  # a failed recheck never drops the repo's findings
            try:
                _rescan(checkov, Path(tmp) / "fixed", rows)
                break
            except (ScanFailed, subprocess.TimeoutExpired) as exc:
                print(f"  {entry['repo']} recheck failed: {str(exc)[-200:]}", file=sys.stderr)
                if last:
                    return "scanned, recheck failed", rows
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
        "locate_compared": sum(r.locate_matches is not None for r in rows),
        "locate_mismatches": sum(r.locate_matches is False for r in rows),
        "fixed": len(fixed),
        "fixed_rescanned": sum(r.rescan_ok is not None for r in fixed),
        "fixed_rescan_clean": sum(r.rescan_ok is True for r in fixed),
        "fixed_fmt_ok": sum(r.fmt_ok is True for r in fixed),
        "fixed_fmt_ok_before": sum(r.fmt_before is True for r in fixed),
        "fmt_broken_by_fix": sum(r.fmt_before is True and r.fmt_ok is False for r in fixed),
        "fixed_fmt_checked": sum(r.fmt_ok is not None for r in fixed),
        "validate": {
            "ran": any(r.validate_before is not None for r in fixed),
            "valid_before": len(both),
            "still_valid_after": sum(r.validate_after is True for r in both),
        },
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
        except ScanFailed as exc:
            print(f"  {entry['repo']} scan failed: {str(exc)[-200:]}", file=sys.stderr)
            return "scan failed", []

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
