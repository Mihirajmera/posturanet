"""The real-world corpus harness, offline: the provider-less plan, reason grouping, and one
Checkov finding run end to end on repo fixtures (no clone, no Checkov, no network)."""

from __future__ import annotations

import json
import re
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))

from bench import v2  # noqa: E402
from bench.wild import run as wild  # noqa: E402

FIX = ROOT / "tests" / "fixtures"
SCAN = json.loads((FIX / "findings" / "checkov_scan.json").read_text(encoding="utf-8"))


def _item(check: str, resource: str, file: str, line: int) -> dict[str, object]:
    reports = SCAN if isinstance(SCAN, list) else [SCAN]
    base = dict(reports[0]["results"]["failed_checks"][0])
    base.update(check_id=check, resource=resource, file_path=file, file_line_range=[line, line + 5])
    return {**base, "_check_type": "terraform"}


def test_a_counted_instance_is_in_the_synthetic_state() -> None:
    (res, other) = wild._state('"a"', ("t", "x", {}), ("t", "y", {}))["resources"]
    assert res["instances"][0]["index_key"] == "a" and "index_key" not in other["instances"][0]


def test_plan_double_reports_only_changed_resources(tmp_path: Path) -> None:
    before = tmp_path / "before"
    shutil.copytree(FIX / "tf" / "basic" / "modules" / "bastion", before)
    after = tmp_path / "after"
    shutil.copytree(before, after)
    main = after / "main.tf"
    main.write_text(main.read_text(encoding="utf-8").replace("0.0.0.0/0", "10.0.4.12/32"))
    _, plan = wild.WildTerraform(before).plan_json(after, None)
    (rc,) = plan["resource_changes"]
    assert rc["address"] == "aws_security_group.this" and rc["change"]["actions"] == ["update"]
    _, same = wild.WildTerraform(before).plan_json(before, None)
    assert same["resource_changes"] == []


def test_reasons_are_grouped() -> None:
    assert (
        wild.group_reason("from_port is not a literal value (var.port)")
        == "value from a variable or expression"
    )
    assert wild.group_reason("too little flow log evidence") == "evidence"
    assert wild.group_reason("something new") == "other"


def test_one_s3_finding_runs_through_the_real_pipeline(tmp_path: Path) -> None:
    repo = tmp_path / "src"
    shutil.copytree(FIX / "tf" / "s3", repo)
    (repo / "state.fixture.json").unlink()
    item = _item("CKV_AWS_56", "aws_s3_bucket_public_access_block.reports", "/main.tf", 9)
    row = wild.Row("synthetic/repo", "CKV_AWS_56", "s3", str(item["resource"]), "/main.tf", 9)
    work = tmp_path / "work"
    work.mkdir()
    wild.run_finding(row, repo, item, work)
    assert row.located and row.locate_matches
    assert row.outcome in ("FIXED", "STOPPED"), row
    if row.outcome == "STOPPED":
        assert row.reason


def test_totals_hold_no_repo_names() -> None:
    row = wild.Row("owner/name", "CKV_AWS_24", "security group", "aws_security_group.x", "/a.tf", 1)
    row.outcome = "CRASHED"
    data = wild.totals(wild.Counter({"scanned": 1}), [row])
    assert "owner/name" not in json.dumps(data) and data["crashed"] == 1


def test_an_unreadable_scan_is_a_failure_not_zero_findings(tmp_path: Path) -> None:
    with pytest.raises(wild.ScanFailed):
        wild._checkov("git --version", tmp_path)  # any program that doesn't print JSON


@pytest.mark.parametrize(
    ("after", "ok"),
    [([], True), (["ssh"], False), (["ssh_2"], False), (["other"], True)],
    ids=["clean", "still-open", "new-sibling-open", "was-open-before"],
)
def test_the_rescan_covers_rules_the_fix_adds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, after: list[str], ok: bool
) -> None:
    def hit(where: str, name: str) -> dict[str, str]:
        resource = f"aws_security_group_rule.{name}"
        return {"file_path": f"/{where}/a.tf", "resource": resource, "check_id": "CKV_AWS_24"}

    before = [hit("0-before", "ssh"), hit("0-before", "other")]
    monkeypatch.setattr(wild, "_checkov", lambda *_: before + [hit("0", n) for n in after])
    row = wild.Row("o/n", "CKV_AWS_24", "security group", "aws_security_group_rule.ssh", "/a", 1)
    row.outcome = "FIXED"
    wild._rescan("checkov", tmp_path, [row])
    assert row.rescan_ok is ok


def test_validate_fix_restores_the_module(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    module, patched = tmp_path / "m", tmp_path / "p"
    module.mkdir()
    patched.mkdir()
    (module / "a.tf").write_text("old")
    (patched / "a.tf").write_text("new")
    (patched / "b.tf").write_text("added")
    seen: list[dict[str, str]] = []

    def fake(root: Path, data: Path, *, init: bool) -> bool:
        seen.append({p.name: p.read_text() for p in root.glob("*.tf")})
        return True

    monkeypatch.setattr(wild, "_validate", fake)
    row = wild.Row("o/n", "CKV_AWS_24", "security group", "aws_security_group.x", "/a.tf", 1)
    wild._validate_fix(row, module, patched, tmp_path / "d", {})
    assert seen == [{"a.tf": "old"}, {"a.tf": "new", "b.tf": "added"}]
    assert {p.name: p.read_text() for p in module.glob("*.tf")} == {"a.tf": "old"}


def test_manifest_pins_every_repo_and_the_report_names_none() -> None:
    manifest = json.loads(wild.MANIFEST.read_text(encoding="utf-8"))
    assert len({r["repo"] for r in manifest["repos"]}) == len(manifest["repos"]) == 300
    assert all(re.fullmatch(r"[0-9a-f]{40}", r["sha"]) for r in manifest["repos"])
    published = [wild.RESULTS.read_text(encoding="utf-8"), "\n".join(v2.report())]
    assert not [r["repo"] for r in manifest["repos"] if any(r["repo"] in t for t in published)]


def test_a_separate_rule_finding_is_planned_and_fixed(tmp_path: Path) -> None:
    repo = tmp_path / "src"
    repo.mkdir()
    (repo / "main.tf").write_text(
        'resource "aws_security_group" "web" {\n  name = "web"\n}\n\n'
        'resource "aws_security_group_rule" "ssh" {\n  type              = "ingress"\n'
        "  security_group_id = aws_security_group.web.id\n  from_port         = 22\n"
        '  to_port           = 22\n  protocol          = "tcp"\n'
        '  cidr_blocks       = ["0.0.0.0/0"]\n}\n',
        encoding="utf-8",
    )
    address = "aws_security_group_rule.ssh"
    row = wild.Row("o/r", "CKV_AWS_24", "security group", address, "main.tf", 5)
    work = tmp_path / "work"
    work.mkdir()
    wild.run_finding(row, repo, _item("CKV_AWS_24", address, "/main.tf", 5), work)
    assert (row.outcome, row.locate_matches) == ("FIXED", True), row.reason
    fixed = (work / "root" / "main.tf").read_text(encoding="utf-8")
    assert "0.0.0.0/0" not in fixed and "10.0.4.12/32" in fixed
