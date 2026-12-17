"""The real-world corpus harness, offline: the provider-less plan, reason grouping, and one
Checkov finding run end to end on repo fixtures (no clone, no Checkov, no network)."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))

from bench.wild import run as wild  # noqa: E402

FIX = ROOT / "tests" / "fixtures"
SCAN = json.loads((FIX / "findings" / "checkov_scan.json").read_text(encoding="utf-8"))


def _item(check: str, resource: str, file: str, line: int) -> dict[str, object]:
    reports = SCAN if isinstance(SCAN, list) else [SCAN]
    base = dict(reports[0]["results"]["failed_checks"][0])
    base.update(check_id=check, resource=resource, file_path=file, file_line_range=[line, line + 5])
    return {**base, "_check_type": "terraform"}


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
    assert wild.group_reason("from_port is not a literal value (var.port)") == "computed value"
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
