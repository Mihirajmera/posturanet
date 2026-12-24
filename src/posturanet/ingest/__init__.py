"""Ingest stage: turn a finding file or a manual target into a `Finding` (FR-1..FR-4, FR-4a).

A finding file is ASFF (Security Hub), OCSF (Security Hub `get-findings-v2`, Prowler
`json-ocsf`, Security Lake), a Terraform scanner report (Checkov `-o json`, Trivy
`config -f json`), Security Hub remediation plans (FR-4c), or a Wiz, Orca or Prisma Cloud
JSON export (FR-4d); the format is detected from the content. A file may hold many findings:
when exactly one of them is a failed finding PosturaNet can fix, that one is used; otherwise
`posturanet findings` lists or splits them.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from posturanet.errors import StageStop, UsageError
from posturanet.ingest import asff, iac, ocsf, plans, vendors
from posturanet.ingest.asff import parse_asff_file
from posturanet.ingest.controls import issue_family
from posturanet.ingest.manual import finding_from_resource_id
from posturanet.ingest.vendors import Rules
from posturanet.models import Finding, FixType

Format = Literal["asff", "ocsf", "checkov", "trivy", "plan", "wiz", "orca", "prisma"]
VENDOR_EXPORTS_DOC = "https://github.com/Mihirajmera/posturanet/blob/main/docs/vendor-exports.md"


@dataclass(frozen=True)
class Entry:
    """One finding in a file: normalized, or the reason it can't be."""

    index: int
    item: dict[str, Any]
    finding: Finding | None
    reason: str | None
    control_id: str | None = None

    @property
    def fixable(self) -> bool:
        return self.finding is not None and self.finding.fix_type is not FixType.UNSUPPORTED


@dataclass(frozen=True)
class FindingsFile:
    path: Path
    format: Format
    raw_sha256: str
    entries: list[Entry]

    @property
    def fixable(self) -> list[Entry]:
        return [e for e in self.entries if e.fixable]


def issue_of(f: Finding) -> tuple[str, str, str]:
    """The same problem across scanner files, before locate: control family, account, short
    resource id.

    `arn:aws:ec2:us-east-1:123456789012:security-group/sg-1` and `sg-1` are one resource, and
    EC2.13 and EC2.19 on it are one problem (`controls.issue_family`).
    shortcut: Checkov/Trivy name a Terraform address, not an id, so they only merge with the
    others at PR time (idempotency.issue on the located address).
    """
    rid = f.resource.id
    parts = rid.split(":")
    account = parts[4] if rid.startswith("arn:") and len(parts) > 5 else f.resource.account or ""
    return issue_family(f.control_id), account, parts[-1].rsplit("/", 1)[-1]


def read_findings(path: Path, rules: Rules | None = None) -> FindingsFile:
    """`rules`: the customer's vendor rule -> control mappings (`detectors.<vendor>.rules`)."""
    if not path.is_file():
        raise UsageError(f"finding file not found: {path}")
    raw = path.read_bytes()
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        if _looks_like_csv(raw):
            raise UsageError(
                f"{path} looks like a CSV export. PosturaNet reads Wiz, Orca and Prisma Cloud "
                "findings as JSON from their APIs only: none of them documents its CSV columns, "
                "and PosturaNet doesn't guess them. Export the same findings as JSON and pass "
                "that file instead:\n"
                "  Wiz           the issuesV2 GraphQL query\n"
                "  Orca          POST <your Orca address>/api/serving-layer/query\n"
                "  Prisma Cloud  GET /v2/alert?detailed=true\n"
                f"Copy-paste commands: {VENDOR_EXPORTS_DOC}"
            ) from exc
        raise UsageError(f"{path} is not valid JSON: {exc.msg} (line {exc.lineno})") from exc
    except RecursionError as exc:
        raise UsageError(f"{path} is nested too deeply to be a findings file") from exc
    except ValueError as exc:  # bytes that aren't UTF-8, or a number thousands of digits long
        raise UsageError(f"{path} is not valid JSON: {exc}") from exc
    sha = hashlib.sha256(raw).hexdigest()
    try:
        fmt, items = _items(doc)
    except _SHAPE_ERRORS as exc:  # a scanner's format with a field of the wrong type
        raise UsageError(f"{path} doesn't match any findings format PosturaNet reads") from exc
    entries = [_entry(i, item, fmt, sha, rules) for i, item in enumerate(items)]
    return FindingsFile(path=path, format=fmt, raw_sha256=sha, entries=entries)


def parse_item(
    item: dict[str, Any], fmt: Format, *, raw_sha256: str, rules: Rules | None = None
) -> Finding:
    if fmt == "wiz" or fmt == "orca" or fmt == "prisma":
        return vendors.parse_item(item, fmt, raw_sha256=raw_sha256, rules=rules)
    if fmt == "ocsf":
        return ocsf.parse_ocsf_item(item, raw_sha256=raw_sha256)
    if fmt == "checkov":
        return iac.parse_checkov_item(item, raw_sha256=raw_sha256)
    if fmt == "trivy":
        return iac.parse_trivy_item(item, raw_sha256=raw_sha256)
    if fmt == "plan":
        return plans.parse_plan_item(item, raw_sha256=raw_sha256)
    return asff.parse_asff_item(item, raw_sha256=raw_sha256)


def document_for(item: dict[str, Any], fmt: Format) -> Any:
    """A file holding just this finding, in its scanner's own format."""
    if fmt == "checkov":
        return iac.checkov_document(item)
    if fmt == "trivy":
        return iac.trivy_document(item)
    if fmt == "ocsf":
        return item
    if fmt == "wiz" or fmt == "orca" or fmt == "prisma":
        return vendors.document_for(item, fmt)
    if fmt == "plan":
        return plans.plan_document(item)
    return {"Findings": [item]}


def ingest(target: str, rules: Rules | None = None) -> Finding:
    """`target` is a finding file (ASFF, OCSF, Checkov, Trivy, Wiz, Orca or Prisma Cloud
    JSON), or a resource id such as `sg-0a91f3c2`."""
    path = Path(target)
    if not (path.suffix.lower() == ".json" or path.is_file()):
        return finding_from_resource_id(target)
    found = read_findings(path, rules)
    if len(found.entries) == 1:
        e = found.entries[0]
        if e.finding is not None and e.reason:  # an unmapped vendor rule
            raise StageStop("ingest", e.reason, [f"see `posturanet findings list {path} --all`"])
        try:
            return parse_item(e.item, found.format, raw_sha256=found.raw_sha256, rules=rules)
        except _SHAPE_ERRORS as exc:
            raise StageStop("ingest", str(e.reason), ["check the scanner's export"]) from exc
    if not found.entries:
        raise UsageError(f"{path} holds no failed findings: nothing to fix")
    fixable = found.fixable
    if len(fixable) == 1 and fixable[0].finding is not None:
        return fixable[0].finding
    raise UsageError(
        f"{path} holds {len(found.entries)} findings, {len(fixable)} of them failed findings "
        f"PosturaNet can fix; see them with `posturanet findings list {path}` and write one "
        f"file each with `posturanet findings split {path} --out findings/`"
    )


def _items(doc: Any) -> tuple[Format, list[dict[str, Any]]]:
    if plans.looks_like_plans(doc):
        return "plan", plans.plan_items(doc)
    vendor = vendors.detect(doc)
    if vendor is not None:
        return vendor
    doc = ocsf.unwrap(doc)  # get-findings-v2 output and EventBridge events hold OCSF
    if isinstance(doc, dict) and "Findings" in doc:
        return "asff", asff.findings_in(doc)
    if iac.looks_like_checkov(doc):
        return "checkov", iac.checkov_items(doc)
    if iac.looks_like_trivy(doc):
        return "trivy", iac.trivy_items(doc)
    first = doc[0] if isinstance(doc, list) and doc else doc
    if isinstance(first, dict) and ocsf.looks_like_ocsf(first):
        return "ocsf", ocsf.findings_in(doc)
    return "asff", asff.findings_in(doc)


# Finding files are untrusted input: a field of an unexpected type is a malformed finding, not
# a crash (internal assessment 2026-12, found by fuzzing).
_SHAPE_ERRORS = (
    AttributeError,
    TypeError,
    KeyError,
    IndexError,
    ValueError,
    RecursionError,
    OverflowError,  # a timestamp outside the platform's range (OSError on Windows)
    OSError,
)


def _entry(index: int, item: dict[str, Any], fmt: Format, sha: str, rules: Rules | None) -> Entry:
    try:
        return _parse_entry(index, item, fmt, sha, rules)
    except _SHAPE_ERRORS as exc:
        reason = f"malformed {fmt} finding ({type(exc).__name__}); skipped"
        return Entry(index, item, None, reason, None)


def _parse_entry(
    index: int, item: dict[str, Any], fmt: Format, sha: str, rules: Rules | None
) -> Entry:
    try:
        finding = parse_item(item, fmt, raw_sha256=sha, rules=rules)
        reason = None
        if (fmt == "wiz" or fmt == "orca" or fmt == "prisma") and finding.control_id == (
            rule := vendors.rule_id_of(item, fmt)
        ):
            reason = vendors.unmapped_reason(fmt, rule)  # G4: unmapped still ends in an outcome
        return Entry(index, item, finding, reason, finding.control_id)
    except StageStop as exc:
        control = None
        if fmt == "ocsf":
            with contextlib.suppress(StageStop):
                control = ocsf.control_id_of(item)
        elif fmt == "wiz" or fmt == "orca" or fmt == "prisma":
            control = vendors.rule_id_of(item, fmt) or None
        return Entry(index, item, None, exc.reason, control)


def _looks_like_csv(raw: bytes) -> bool:
    head = raw.removeprefix(b"\xef\xbb\xbf").split(b"\n", 1)[0]
    return b"," in head and not head.lstrip().startswith((b"{", b"["))


__all__ = [
    "Entry",
    "FindingsFile",
    "finding_from_resource_id",
    "ingest",
    "parse_asff_file",
    "document_for",
    "parse_item",
    "read_findings",
]
