"""Fixes for rules whose values come from a variable or local (#116)."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from fakes import FakeTerraform
from posturanet.errors import StageStop
from posturanet.evidence import FileSource
from posturanet.gate import check_source
from posturanet.locate.modules import Values, read_tree
from posturanet.models import BehaviorContract
from posturanet.models.config import SynthesisConfig, load_config
from posturanet.pipeline import Context, run_fix_full
from posturanet.synth import make_diff, synthesize
from posturanet.synth.rule_resources import SeparateRules, read_group

VARS = """variable "cidrs" {
  type    = list(string)
  default = ["0.0.0.0/0"]
}

variable "port" {
  default = "22"
}

variable "none" {}

locals {
  any    = "0.0.0.0/0"
  copy   = var.cidrs
  prefix = "10.0"
}
"""
SG = """resource "aws_security_group" "web" {{
  ingress {{
    description = "ssh"
    from_port   = {port}
    to_port     = {port}
    protocol    = "tcp"
    cidr_blocks = {cidrs}
  }}
}}
"""
OLD_RULE = """resource "aws_security_group" "web" {{
}}

resource "aws_security_group_rule" "ssh" {{
  type              = "ingress"
  security_group_id = aws_security_group.web.id
  from_port         = {port}
  to_port           = {port}
  protocol          = "tcp"
  cidr_blocks       = {cidrs}
}}
"""
CALL = 'module "sg" {{\n  source = "{source}"\n{args}}}\n'
BOTH = pytest.mark.parametrize("form", [SG, OLD_RULE], ids=["inline", "separate"])


def _write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")


def _contract(*cidrs: str) -> BehaviorContract:
    return BehaviorContract.model_validate(
        {
            "resource": "aws_security_group.web",
            "observed": {
                "source": "s",
                "confidence": "high",
                "window": {"start": "2026-08-01", "end": "2026-10-29", "days": 89},
            },
            "must_allow": [{"cidr": c, "port": 22, "proto": "tcp"} for c in cidrs],
            "must_deny": [{"cidr": "0.0.0.0/0", "port": 22, "proto": "tcp"}],
            "unknown_risk": "",
        }
    )


def _fixed(repo: Path, form: str, port: str, cidrs: str) -> str:
    _write(repo, {"main.tf": form.format(port=port, cidrs=cidrs), "vars.tf": VARS})
    sg = read_group(repo, repo, "aws_security_group.web", repo / "main.tf", 1)
    synth = synthesize(_contract("10.0.4.12/32"), sg.rules(), SynthesisConfig())
    if isinstance(sg, SeparateRules):
        diff = sg.edit(repo, synth)[0]
    else:
        diff = make_diff(repo, sg, synth, "aws_security_group.web")
    assert [f.path for f in diff.files] == ["main.tf"]
    new = diff.files[0].new_content
    _write(repo, {"main.tf": new})
    again = read_group(repo, repo, "aws_security_group.web", repo / "main.tf", 1)
    assert again.rules() == sorted({*synth.kept, *synth.added})
    return new


@BOTH
@pytest.mark.parametrize("cidrs", ["var.cidrs", "[local.any]", '["${local.any}"]', "local.copy"])
def test_the_source_becomes_a_literal_and_the_port_stays(
    tmp_path: Path, form: str, cidrs: str
) -> None:
    new = _fixed(tmp_path, form, "var.port", cidrs)
    assert '= ["10.0.4.12/32"]' in new and cidrs not in new
    assert new.count("= var.port") == 2


@BOTH
def test_other_sources_in_the_list_stay(tmp_path: Path, form: str) -> None:
    new = _fixed(tmp_path, form, "22", '["${local.prefix}.8.0/24", local.any]')
    assert '["10.0.8.0/24"]' in new and '["10.0.4.12/32"]' in new


NETWORK = 'resource "aws_vpc" "main" {{\n  cidr_block = {}\n}}\n'


@BOTH
@pytest.mark.parametrize("block", ['"10.0.0.0/16"', '"${local.prefix}.0.0/16"'])
def test_a_network_range_written_in_the_code_is_read(tmp_path: Path, form: str, block: str) -> None:
    _write(tmp_path, {"vpc.tf": NETWORK.format(block)})
    new = _fixed(tmp_path, form, "22", '[aws_vpc.main.cidr_block, "0.0.0.0/0"]')
    assert '= ["10.0.0.0/16"]' in new  # the observed source is inside the network


@pytest.mark.parametrize(
    ("block", "raw"),
    [
        ("var.none", "[aws_vpc.main.cidr_block]"),
        ('"10.0.0.0/16"', "[aws_vpc.other.cidr_block]"),
        ('"10.0.0.0/16"', "aws_vpc.main.cidr_block_associations"),
        ('"10.0.0.0/16"', "[data.aws_vpc.main.cidr_block]"),
    ],
)
def test_a_network_range_the_code_does_not_show_stops(tmp_path: Path, block: str, raw: str) -> None:
    main = SG.format(port="22", cidrs=raw)
    _write(tmp_path, {"vars.tf": VARS, "vpc.tf": NETWORK.format(block), "main.tf": main})
    with pytest.raises(StageStop, match="not a literal value"):
        read_group(tmp_path, tmp_path, "aws_security_group.web", tmp_path / "main.tf", 1)


OUTSIDE = {
    "tfvars": {"env/prod.tfvars": 'cidrs = ["10.1.0.0/16"]\n'},
    "tfvars-json": {"prod.tfvars.json": '{"port": 1, "cidrs": ["10.1.0.0/16"]}\n'},
    "override-file": {"vars_override.tf": 'variable "cidrs" {\n  default = []\n}\n'},
    "json-syntax": {"extra.tf.json": "{}"},
    "called-by-another-root": {"other/main.tf": CALL.format(source="../", args="")},
    "declared-twice": {"more.tf": 'variable "cidrs" {\n  default = ["0.0.0.0/0"]\n}\n'},
}


@pytest.mark.parametrize("files", OUTSIDE.values(), ids=OUTSIDE.keys())
def test_a_value_something_else_can_set_stops(tmp_path: Path, files: dict[str, str]) -> None:
    main = SG.format(port="22", cidrs="var.cidrs")
    _write(tmp_path, {"vars.tf": VARS, "main.tf": main, **files})
    with pytest.raises(StageStop, match="not a literal value"):
        read_group(tmp_path, tmp_path, "aws_security_group.web", tmp_path / "main.tf", 1)


@pytest.mark.parametrize(
    "raw",
    [
        "var.none",
        "var.missing",
        "var.cidrs[0]",
        "concat(var.cidrs, [])",
        "var.port == 1 ? [] : var.cidrs",
        "[var.cidrs]",
        '["$${local.any}"]',
        "data.var.cidrs",
        "module.x.local.any",
    ],
)
def test_other_expressions_stop(tmp_path: Path, raw: str) -> None:
    _write(tmp_path, {"vars.tf": VARS, "main.tf": SG.format(port="22", cidrs=raw)})
    with pytest.raises(StageStop, match="not a literal value"):
        read_group(tmp_path, tmp_path, "aws_security_group.web", tmp_path / "main.tf", 1)


def _expand(root: Path, raw: str, path: tuple[str, ...]) -> str:
    tree = read_tree(root, root)
    inst = tree.at(path)
    assert inst is not None
    return Values(tree, inst).expand(raw)


@pytest.mark.parametrize(
    ("args", "want"),
    [
        ("", '["0.0.0.0/0"]'),
        ('  cidrs = ["10.1.0.0/16"]\n', '["10.1.0.0/16"]'),
        ("  cidrs = local.net\n", '["10.2.0.0/16"]'),
        ("  cidrs = data.x.y.z\n", "var.cidrs"),
        ("  cidrs = null\n", "var.cidrs"),
    ],
)
def test_a_module_argument_wins_over_the_default(tmp_path: Path, args: str, want: str) -> None:
    call = CALL.format(source="./mod", args=args)
    main = call + 'locals {\n  net = ["10.2.0.0/16"]\n}\n'
    _write(tmp_path, {"mod/vars.tf": VARS, "main.tf": main})
    assert _expand(tmp_path, "var.cidrs", ("sg",)) == want


def test_locals_that_refer_to_each_other_stop(tmp_path: Path) -> None:
    _write(tmp_path, {"main.tf": "locals {\n  a = local.b\n  b = local.a\n}\n"})
    assert _expand(tmp_path, "local.a", ()) == "local.a"


def test_tfvars_of_another_root_dont_count(tmp_path: Path) -> None:
    _write(tmp_path, {"app/vars.tf": VARS, "db/main.tf": "", "db/x.tfvars": "cidrs = []\n"})
    tree = read_tree(tmp_path / "app", tmp_path)
    assert Values(tree, tree.instances[0]).expand("var.cidrs") == '["0.0.0.0/0"]'


# --- the whole pipeline


@pytest.fixture
def variable_repo(basic_repo: Path, tmp_path: Path) -> Path:
    repo = tmp_path / "r"
    shutil.copytree(basic_repo, repo)
    main = repo / "modules/bastion/main.tf"
    text = main.read_text(encoding="utf-8").replace('["0.0.0.0/0"]', "var.cidrs")
    main.write_text(text + "\n" + VARS, encoding="utf-8", newline="\n")
    return repo


def test_full_fix_and_the_gate(
    variable_repo: Path, flows_path: Path, sg_finding_path: Path
) -> None:
    config, _ = load_config(variable_repo)
    ctx = Context(mode="check", evidence=FileSource(flows_path), terraform=FakeTerraform())
    record, p = run_fix_full(str(sg_finding_path), variable_repo, config, ctx)
    assert record.result == "VALIDATED", (record.stages, p and p.report.checks)
    assert p is not None
    assert any("no longer reads var.cidrs" in u for u in p.unknowns)
    # The gate reads the original code: a default could be overridden, so it is never PASS.
    main = variable_repo / "modules/bastion/main.tf"
    safe = main.read_text(encoding="utf-8").replace('["0.0.0.0/0"]', '["10.0.4.12/32"]')
    main.write_text(safe, encoding="utf-8")
    assert check_source(variable_repo, config).status == "UNKNOWN"


def test_a_value_set_outside_the_repo_is_caught_by_the_state(
    variable_repo: Path, flows_path: Path, sg_finding_path: Path
) -> None:
    """The code says 0.0.0.0/0; the live group also has 192.168.9.0/24, as TF_VAR_cidrs would."""
    state = variable_repo / "state.fixture.json"
    live = state.read_text(encoding="utf-8")
    assert '"0.0.0.0/0"' in live
    state.write_text(live.replace('"0.0.0.0/0"', '"0.0.0.0/0", "192.168.9.0/24"'), "utf-8")
    config, _ = load_config(variable_repo)
    ctx = Context(mode="check", evidence=FileSource(flows_path), terraform=FakeTerraform())
    record, p = run_fix_full(str(sg_finding_path), variable_repo, config, ctx)
    assert p is None
    assert any("doesn't match the rules in the Terraform state" in s.summary for s in record.stages)
