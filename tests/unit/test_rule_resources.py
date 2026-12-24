"""Fixes for groups whose rules are separate resources (#115), and clearer stops (#116, #117)."""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest

from fakes import FakeTerraform, confirm_sources, ingress_json
from posturanet.errors import StageStop
from posturanet.evidence import FileSource
from posturanet.gate import check_plan, check_source
from posturanet.locate.modules import set_at
from posturanet.models import BehaviorContract, NetRule
from posturanet.models.config import SynthesisConfig, load_config
from posturanet.pipeline import Context, run_fix_full
from posturanet.synth import synthesize
from posturanet.synth.rule_resources import SeparateRules, group_rules, read_group
from posturanet.synth.sg_rules import Rule, parse_security_group
from posturanet.validate.plan_scope import check_rule_scope
from posturanet.validate.tf import SubprocessTerraform, TfResult

GROUP = 'resource "aws_security_group" "web" {\n  name = "web"\n}\n\n'
VPC_RULE = """# SSH for the ops team
resource "aws_vpc_security_group_ingress_rule" "ssh" {
  security_group_id = aws_security_group.web.id
  description       = "ssh"
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"

  tags = {
    Team = "ops"
  }
}
"""
OLD_RULE = """resource "aws_security_group_rule" "ssh" {
  type              = "ingress"
  security_group_id = aws_security_group.web.id
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
  ipv6_cidr_blocks  = ["::/0"]
}
"""
TWO = ["10.0.4.12/32", "10.9.8.7/32"]


def _nr(cidr: str, port: int = 22) -> NetRule:
    return NetRule(cidr=cidr, port=port, proto="tcp")


def _contract(allow: list[NetRule]) -> BehaviorContract:
    return BehaviorContract.model_validate(
        {
            "resource": "aws_security_group.web",
            "observed": {
                "source": "s",
                "confidence": "high",
                "window": {"start": "2026-08-01", "end": "2026-10-29", "days": 89},
            },
            "must_allow": allow,
            "must_deny": [_nr("0.0.0.0/0")],
            "unknown_risk": "",
        }
    )


def _read(tmp_path: Path, rules: str, group: str = GROUP) -> Any:
    tf = tmp_path / "main.tf"
    tf.write_text(group + rules, encoding="utf-8", newline="\n")
    return read_group(tmp_path, tmp_path, "aws_security_group.web", tf, 1)


def _fix(tmp_path: Path, rules: str, allow: list[NetRule]) -> tuple[str, dict[str, str]]:
    """The new file and the expected plan. Re-reading it must give exactly the solver's rules."""
    sg = _read(tmp_path, rules)
    assert isinstance(sg, SeparateRules)
    synth = synthesize(_contract(allow), sg.rules(), SynthesisConfig())
    diff, plan = sg.edit(tmp_path, synth)
    new = diff.files[0].new_content
    (tmp_path / "main.tf").write_text(new, encoding="utf-8", newline="\n")
    again = read_group(tmp_path, tmp_path, sg.group, tmp_path / "main.tf", 1)
    assert again.rules() == sorted({*synth.kept, *synth.added})
    tf = SubprocessTerraform("terraform", 30)
    if tf.available():
        assert tf.fmt_check(tmp_path, ["main.tf"]).ok, new
    return new, plan


def test_one_source_per_resource(tmp_path: Path) -> None:
    new, plan = _fix(tmp_path, VPC_RULE, [_nr(c) for c in TWO])
    base = "aws_vpc_security_group_ingress_rule.ssh"
    assert plan == {base: "edit", f"{base}_2": "create"}
    assert new.count("security_group_id = aws_security_group.web.id") == 2
    assert new.count('Team = "ops"') == 2 and new.count("# SSH for the ops team") == 1
    assert "0.0.0.0/0" not in new


def test_list_of_sources_in_one_resource(tmp_path: Path) -> None:
    new, plan = _fix(tmp_path, OLD_RULE, [_nr(c) for c in TWO])
    assert plan == {"aws_security_group_rule.ssh": "edit"}
    assert 'cidr_blocks       = ["10.0.4.12/32", "10.9.8.7/32"]' in new
    assert "ipv6_cidr_blocks" not in new


def test_other_sources_in_the_open_resource_stay(tmp_path: Path) -> None:
    mixed = OLD_RULE.replace('["0.0.0.0/0"]', '["192.168.0.0/16", "0.0.0.0/0"]')
    new, plan = _fix(tmp_path, mixed, [_nr("10.0.4.12/32")])
    assert plan == {
        "aws_security_group_rule.ssh": "edit",
        "aws_security_group_rule.ssh_2": "create",
    }
    assert '["192.168.0.0/16"]' in new and '["10.0.4.12/32"]' in new


def test_unused_open_rule_is_removed(tmp_path: Path) -> None:
    kept = VPC_RULE.replace('"ssh"', '"lan"').replace("0.0.0.0/0", "10.0.0.0/8")
    new, plan = _fix(tmp_path, VPC_RULE + "\n" + kept, [_nr("10.0.4.12/32")])
    assert plan == {"aws_vpc_security_group_ingress_rule.ssh": "delete"}
    assert new.count("resource ") == 2


def test_all_traffic_rule_gets_ports(tmp_path: Path) -> None:
    every = VPC_RULE.replace('ip_protocol       = "tcp"', 'ip_protocol       = "-1"')
    every = "".join(
        ln
        for ln in every.splitlines(keepends=True)
        if "from_port" not in ln and "to_port" not in ln
    )
    new, plan = _fix(tmp_path, every, [_nr("10.0.4.12/32"), _nr("10.0.4.12/32", 443)])
    assert sorted(plan.values()) == ["create", "edit"]
    assert '"-1"' not in new and "from_port" in new


@pytest.mark.parametrize(
    ("rules", "group", "match"),
    [
        (VPC_RULE, None, "both inline ingress and separate"),
        (VPC_RULE.replace("= 22\n", "= var.p\n", 1), GROUP, "aren't literal"),
        (VPC_RULE.replace("  desc", "  count = 2\n  desc"), GROUP, "uses count"),
        (
            VPC_RULE.replace(
                "  tags", "  lifecycle {\n    ignore_changes = [cidr_ipv4]\n  }\n  tags"
            ),
            GROUP,
            "lifecycle",
        ),
        (VPC_RULE.replace("aws_security_group.web.id", "var.sg"), GROUP, "doesn't show which"),
        (VPC_RULE.replace("web.id", "web[0].id"), None, "by index"),
        (VPC_RULE.replace("0.0.0.0/0", "10.0.0.1/99"), GROUP, "invalid address"),
    ],
    ids=[
        "inline-too",
        "non-literal",
        "count",
        "ignore-changes",
        "unknown-group",
        "indexed",
        "bad-cidr",
    ],
)
def test_stops(tmp_path: Path, rules: str, group: str | None, match: str) -> None:
    inline = (
        'resource "aws_security_group" "web" {\n  ingress {\n    from_port   = 443\n'
        '    to_port     = 443\n    protocol    = "tcp"\n    cidr_blocks = ["10.0.0.0/8"]\n  }\n}\n\n'
    )
    with pytest.raises(StageStop, match=match):
        _read(tmp_path, rules, group or inline)


# --- plan checks

BASE = "aws_vpc_security_group_ingress_rule.ssh"


def _rc(address: str, before: str | None, after: str | None, sg: str = "sg-1") -> dict[str, Any]:
    def side(cidr: str | None) -> dict[str, Any] | None:
        if cidr is None:
            return None
        return {
            "security_group_id": sg,
            "cidr_ipv4": cidr,
            "from_port": 22,
            "to_port": 22,
            "ip_protocol": "tcp",
        }

    actions = {(True, True): "update", (False, True): "create", (True, False): "delete"}
    act = "no-op" if before == after else actions[(before is not None, after is not None)]
    return {
        "address": address,
        "type": address.rsplit(".", 2)[-2],
        "change": {"actions": [act], "before": side(before), "after": side(after)},
    }


def _group_rc(address: str, live: list[Rule]) -> dict[str, Any]:
    same = {"id": "sg-1", "ingress": ingress_json(live)}
    return {
        "address": address,
        "type": "aws_security_group",
        "change": {"actions": ["no-op"], "before": same, "after": same},
    }


def test_rule_scope() -> None:
    edit, new = _rc(BASE, "0.0.0.0/0", TWO[0]), _rc(f"{BASE}_2", None, TWO[1])
    expected = {BASE: "edit", f"{BASE}_2": "create"}
    ok = check_rule_scope({"resource_changes": [edit, new]}, expected)
    assert ok.result.value == "pass"
    for bad in ([edit], [edit, new, _rc("aws_x.other_rule", "10.0.0.1/32", None)], [new, new]):
        assert check_rule_scope({"resource_changes": bad}, expected).result.value == "fail"
    gone = _rc(BASE, "0.0.0.0/0", None)
    assert check_rule_scope({"resource_changes": [gone, new]}, expected).result.value == "fail"


def test_group_rules_unknown_is_none() -> None:
    group = _group_rc("aws_security_group.web", [])
    rc = _rc(BASE, None, TWO[0])
    plan = {"resource_changes": [group, rc, _rc(f"{BASE}_x", None, "0.0.0.0/0", "sg-other")]}
    assert group_rules(plan, "aws_security_group.web") == [Rule(TWO[0], 22, 22, "tcp")]
    rc["change"]["after_unknown"] = {"cidr_ipv4": True}
    assert group_rules(plan, "aws_security_group.web") is None


# --- the whole pipeline

ADDRESS = "module.bastion.aws_security_group.this"
OPEN = Rule("0.0.0.0/0", 22, 22, "tcp")


class RuleTerraform(FakeTerraform):
    """Plans separate rules by reading them from the patched files."""

    def __init__(self, live: list[Rule] | None = None) -> None:
        super().__init__()
        self.live = [OPEN] if live is None else live
        self.plan: dict[str, Any] = {}

    def plan_json(self, workdir: Path, state: Path | None) -> tuple[TfResult, dict[str, Any]]:
        sg = read_group(workdir, workdir, ADDRESS, workdir / "modules/bastion/main.tf", 5)
        assert isinstance(sg, SeparateRules)
        changes = []
        for r in sg.found:
            assert r.rules
            was = "0.0.0.0/0" if r.address.endswith(".ssh") else None
            changes.append(_rc(r.address, was, r.rules[0].cidr))
        self.plan = {"resource_changes": [_group_rc(ADDRESS, self.live), *changes]}
        return TfResult(True, ""), self.plan


@pytest.fixture
def separate_repo(basic_repo: Path, tmp_path: Path) -> Path:
    repo = tmp_path / "r"
    shutil.copytree(basic_repo, repo)
    main = repo / "modules/bastion/main.tf"
    text = main.read_text(encoding="utf-8")
    block = parse_security_group(main, 5, "aws_security_group", "this").blocks[0]
    text = text[: block.start].rstrip("\n") + "\n" + text[block.end :].lstrip("\n")
    main.write_text(text, encoding="utf-8", newline="\n")
    rule = VPC_RULE.replace("aws_security_group.web", "aws_security_group.this")
    (repo / "modules/bastion/rules.tf").write_text(rule, encoding="utf-8", newline="\n")
    return repo


def test_full_fix(separate_repo: Path, flows_path: Path, sg_finding_path: Path) -> None:
    config, _ = load_config(separate_repo)
    tf = RuleTerraform()
    ctx = Context(mode="check", evidence=FileSource(flows_path), terraform=tf)
    record, p = run_fix_full(str(sg_finding_path), separate_repo, config, ctx)
    assert record.result == "VALIDATED", (record.stages, p and p.report.checks)
    assert p is not None
    assert [f.path for f in p.diff.files] == ["modules/bastion/rules.tf"]
    assert any("separate resources" in u for u in p.unknowns)

    # The contract check on this same change: held only by the unconfirmed source, then PASS.
    held = check_plan(tf.plan, separate_repo, config)
    assert held.status == "UNKNOWN"
    assert ["nobody has confirmed" in r for r in held.results[0].reasons] == [True]
    confirm_sources(separate_repo)
    assert check_plan(tf.plan, separate_repo, config).status == "PASS"
    rules_tf = separate_repo / "modules/bastion/rules.tf"
    rules_tf.write_text(p.diff.files[0].new_content, encoding="utf-8")
    assert check_source(separate_repo, config).status == "PASS"

    # Dropping one needed source from the plan is never PASS.
    tf.plan["resource_changes"].pop()
    assert check_plan(tf.plan, separate_repo, config).status != "PASS"


def test_live_rule_missing_from_the_code_is_drift(
    separate_repo: Path, flows_path: Path, sg_finding_path: Path
) -> None:
    config, _ = load_config(separate_repo)
    tf = RuleTerraform([OPEN, Rule("192.168.9.0/24", 22, 22, "tcp")])
    ctx = Context(mode="check", evidence=FileSource(flows_path), terraform=tf)
    record, p = run_fix_full(str(sg_finding_path), separate_repo, config, ctx)
    assert p is None and record.validation is not None
    assert {c.id: c.result.value for c in record.validation.checks}["drift"] == "fail"


# --- #116 and #117


def test_quoted_numbers_are_read(tmp_path: Path) -> None:
    tf = tmp_path / "main.tf"
    tf.write_text(
        'resource "aws_security_group" "web" {\n  ingress {\n    from_port = "0"\n'
        '    to_port = "0"\n    protocol = "-1"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'
    )
    rules = parse_security_group(tf, 1, "aws_security_group", "web").rules()
    assert rules == [Rule("0.0.0.0/0", 0, 0, "-1")]


def test_stop_names_where_a_variable_is_set(tmp_path: Path) -> None:
    (tmp_path / "vars.tf").write_text(
        'variable "cidrs" {\n  type    = list(string)\n  default = ["0.0.0.0/0"]\n}\n'
        'variable "bare" {}\nlocals {\n  x = 1\n  y = var.bare\n}\n'
    )
    assert "vars.tf:3" in set_at(tmp_path, "var.cidrs")
    assert "vars.tf:7" in set_at(tmp_path, "[local.x]")
    assert set_at(tmp_path, "var.bare") == set_at(tmp_path, "local.y") == ""
    tf = tmp_path / "main.tf"
    tf.write_text(
        'resource "aws_security_group" "web" {\n  ingress {\n    from_port = 22\n'
        '    to_port = 22\n    protocol = "tcp"\n    cidr_blocks = var.cidrs\n  }\n}\n'
    )
    with pytest.raises(StageStop) as stop:
        parse_security_group(tf, 1, "aws_security_group", "web")
    assert "vars.tf:3" in stop.value.next_steps[0]


@pytest.mark.parametrize(
    ("value", "stops"), [("[]", False), ("[{\n    from_port = 22\n  }]", True)]
)
def test_ingress_as_a_list(tmp_path: Path, value: str, stops: bool) -> None:
    tf = tmp_path / "main.tf"
    tf.write_text(f'resource "aws_security_group" "web" {{\n  ingress = {value}\n}}\n')
    if not stops:
        assert parse_security_group(tf, 1, "aws_security_group", "web").rules() == []
        return
    with pytest.raises(StageStop, match="as a list"):
        parse_security_group(tf, 1, "aws_security_group", "web")
