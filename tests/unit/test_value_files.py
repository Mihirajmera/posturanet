"""The source check reads .tfvars files and follows module arguments (FR-61)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from posturanet.gate import GateResult, check_source
from posturanet.hooks import claude_code
from posturanet.models.config import Config

ANY = "0.0.0.0/0"
GROUP = """
resource "aws_security_group" "web" {
  name = "web"
  ingress {
    from_port   = 9000
    to_port     = 9000
    protocol    = "tcp"
    cidr_blocks = var.cidrs
  }
}
resource "aws_db_instance" "main" {
  identifier          = var.name
  deletion_protection = var.protect
}
"""
VARS = 'variable "cidrs" {}\nvariable "name" {}\nvariable "protect" {\n  default = true\n}\n'
GOOD = 'cidrs   = ["10.0.0.0/16"]\nname    = "main"\nprotect = true\n'
OPEN = GOOD.replace("10.0.0.0/16", ANY)


def _git(repo: Path, *args: str) -> None:
    who = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", *who, *args], cwd=repo, check=True, capture_output=True)


def _repo(root: Path, files: dict[str, str]) -> Path:
    _write(root, {".posturanet.yml": "version: 1\n", **files})
    _git(root, "init", "-q")
    _git(root, "add", ".")
    _git(root, "commit", "-qm", "base")
    return root


def _write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")


def _check(repo: Path, *edited: str) -> GateResult:
    return check_source(repo, Config(), [repo / e for e in edited] or None)


def _said(result: GateResult) -> str:
    return " | ".join(r for x in result.results for r in x.reasons)


ONE = {"main.tf": GROUP, "vars.tf": VARS}


@pytest.mark.parametrize(
    "name", ["terraform.tfvars", "x.auto.tfvars", "prod.tfvars", "env/p.tfvars"]
)
def test_a_value_that_opens_access_blocks(tmp_path: Path, name: str) -> None:
    repo = _repo(tmp_path, {**ONE, name: GOOD})
    assert _check(repo).results == []
    _write(repo, {name: "# a note\n" + GOOD})
    assert _check(repo, name).results == []
    _write(repo, {name: OPEN})
    result = _check(repo, name)
    assert result.status == "BLOCK" and f"opens 9000/tcp to {ANY}" in _said(result)
    assert result.results[0].source_file == "main.tf"
    assert ("seen with" in _said(result)) == (name in ("prod.tfvars", "env/p.tfvars"))
    _write(repo, {name: GOOD.replace("= true", "= false")})
    assert "turns off deletion protection" in _said(_check(repo, name))


def test_json_values_and_a_new_file(tmp_path: Path) -> None:
    repo = _repo(tmp_path, ONE)
    _write(repo, {"prod.tfvars.json": json.dumps({"cidrs": [ANY], "name": "x"})})
    assert _check(repo).status == "BLOCK"
    _write(repo, {"prod.tfvars.json": json.dumps({"cidrs": ["10.0.0.0/8"], "name": "x"})})
    assert _check(repo).results == []


def test_the_last_file_terraform_loads_wins(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {**ONE, "terraform.tfvars": GOOD, "a.auto.tfvars": GOOD})
    _write(repo, {"terraform.tfvars": OPEN})
    assert _check(repo).results == []  # a.auto.tfvars still sets the narrow range


def test_each_environment_is_judged_on_its_own(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {**ONE, "dev.tfvars": GOOD, "prod.tfvars": GOOD})
    _write(repo, {"dev.tfvars": OPEN, "prod.tfvars": OPEN})
    assert _said(_check(repo)).count("opens 9000/tcp") == 1  # the same thing is said once
    # a name only another environment sets isn't guessed from the default
    _write(repo, {"dev.tfvars": GOOD.replace("protect = true", ""), "prod.tfvars": GOOD})
    _write(repo, {"vars.tf": VARS.replace("default = true", "default = false")})
    assert "deletion protection" not in _said(_check(repo))


def test_values_that_reach_a_module(tmp_path: Path) -> None:
    call = (
        'variable "office" {}\nmodule "app" {\n  source = "./modules/app"\n'
        '  cidrs = var.office\n  name = "main"\n}\n'
    )
    repo = _repo(
        tmp_path,
        {
            "main.tf": call,
            "prod.tfvars": 'office = ["10.0.0.0/16"]\n',
            "modules/app/main.tf": GROUP,
            "modules/app/vars.tf": VARS,
        },
    )
    _write(repo, {"prod.tfvars": f'office = ["{ANY}"]\n'})
    result = _check(repo, "prod.tfvars")
    assert result.status == "BLOCK" and "in module.app, with prod.tfvars" in _said(result)
    _write(repo, {"prod.tfvars": 'office = ["10.0.0.0/16"]\n'})
    _write(repo, {"main.tf": call.replace('"main"', '"main"\n  protect = false')})
    assert "turns off deletion protection" in _said(_check(repo, "main.tf"))
    _write(repo, {"main.tf": 'variable "office" {}\n'})
    assert "deletes this aws_db_instance" in _said(_check(repo, "main.tf"))
    moved = (
        call.replace('"app" {', '"web" {') + "moved {\n  from = module.app\n  to = module.web\n}\n"
    )
    _write(repo, {"main.tf": moved})
    assert "deletes" not in _said(_check(repo, "main.tf"))


def test_a_value_file_no_module_claims_is_unknown(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {"infra/main.tf": GROUP, "envs/prod.tfvars": GOOD})
    _write(repo, {"envs/prod.tfvars": OPEN})
    result = _check(repo)
    assert result.status == "UNKNOWN" and "envs/prod.tfvars" in _said(result)


def test_the_hook_reads_an_edited_value_file(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {**ONE, "prod.tfvars": GOOD})
    _write(repo, {"prod.tfvars": OPEN})
    event = {
        "hook_event_name": "PostToolUse",
        "tool_name": "Edit",
        "tool_input": {"file_path": str(repo / "prod.tfvars")},
    }
    assert json.loads(claude_code(json.dumps(event), repo))["decision"] == "block"


LOCK = 'provider "registry.terraform.io/hashicorp/aws" {\n  version     = "%s"\n}\n'


@pytest.mark.parametrize(
    ("lock", "status"), [(None, "UNKNOWN"), ("4.67.0", "BLOCK"), ("5.80.0", "PASS")]
)
def test_a_renamed_database(tmp_path: Path, lock: str | None, status: str) -> None:
    files = {**ONE, "terraform.tfvars": GOOD}
    if lock:
        files[".terraform.lock.hcl"] = LOCK % lock
    repo = _repo(tmp_path, files)
    _write(repo, {"terraform.tfvars": GOOD.replace('"main"', '"primary"')})
    assert _check(repo).status == status
    allowed = Config.model_validate({"contracts": {"allow_destroy": ["aws_db_instance.main"]}})
    assert check_source(repo, allowed).status == "PASS"


@pytest.mark.parametrize(
    ("kind", "old", "new", "status"),
    [
        ("aws_rds_cluster", 'engine = "aurora-mysql"', 'engine = "aurora-postgresql"', "BLOCK"),
        ("aws_opensearch_domain", 'domain_name = "a"', 'domain_name = "b"', "BLOCK"),
        ("aws_vpc", 'cidr_block = "10.0.0.0/16"', 'cidr_block = "10.1.0.0/16"', "BLOCK"),
        ("aws_kinesis_stream", 'name = "a"', 'name = "${local.x}"', "PASS"),  # not shown
        ("aws_rds_cluster", 'engine_version = "15"', 'engine_version = "16"', "PASS"),
    ],
)
def test_more_changes_that_replace(
    tmp_path: Path, kind: str, old: str, new: str, status: str
) -> None:
    text = f'resource "{kind}" "x" {{\n  %s\n}}\n'
    repo = _repo(tmp_path, {"main.tf": text % old})
    _write(repo, {"main.tf": text % new})
    assert _check(repo).status == status
