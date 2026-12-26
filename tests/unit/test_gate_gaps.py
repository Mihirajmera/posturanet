"""Gate gaps #103 (rules in other modules), #104 (moved resources), #105 (IAM attachments)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from test_redteam_gate import (
    GOOD_SG_TF,
    IAM,
    NETWORK,
    SG,
    _ingress,
    _plan,
    _repo,
    _sg_change,
)

from posturanet.deliver.github import GitHub
from posturanet.deliver.gitlab import GitLab
from posturanet.gate import check_plan, check_source
from posturanet.iamfix.contract import dump
from posturanet.locate.modules import read_tree
from posturanet.models import Config
from posturanet.models.iam import IamContract

# These tests are about contracts; the exposure rules (FR-61) have their own in test_exposure.py.
CONFIG = Config.model_validate({"contracts": {"exposure": False}})
NET = {**NETWORK, "resource": "module.net.aws_security_group.web"}
OUTPUT = 'output "sg_id" {\n  value = aws_security_group.web.id\n}\n'
CALL = 'module "net" {\n  source = "./net"\n}\n'


def _rule_tf(target: str, cidr: str = '"0.0.0.0/0"') -> str:
    return f"""resource "aws_vpc_security_group_ingress_rule" "ssh" {{
  security_group_id = {target}
  cidr_ipv4         = {cidr}
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
}}
"""


# --- #103 source


@pytest.mark.parametrize(
    ("files", "edited"),
    [
        ({"main.tf": CALL + _rule_tf("module.net.sg_id")}, "main.tf"),
        ({"main.tf": CALL + _rule_tf("local.sg") + "locals {\n  sg = module.net.sg_id\n}\n"}, None),
        (
            {
                "main.tf": CALL + 'module "rules" {\n  source = "./rules"\n'
                "  target = module.net.sg_id\n}\n",
                "rules/main.tf": 'variable "target" {}\n' + _rule_tf("var.target"),
            },
            "main.tf",
        ),
    ],
    ids=["parent", "local", "sibling-through-variable"],
)
def test_rule_in_another_module_is_block(
    tmp_path: Path, files: dict[str, str], edited: str | None
) -> None:
    repo = _repo(tmp_path, {"net/main.tf": GOOD_SG_TF + OUTPUT, **files}, NET)
    wanted = [repo / edited] if edited else None
    result = check_source(repo, CONFIG, wanted)
    assert result.status == "BLOCK", result.to_dict()


def test_rule_on_a_different_group_elsewhere_is_pass(tmp_path: Path) -> None:
    """The same directory called twice: a rule on the other copy isn't on this group."""
    root = CALL + 'module "other" {\n  source = "./net"\n}\n' + _rule_tf("module.other.sg_id")
    repo = _repo(tmp_path, {"main.tf": root, "net/main.tf": GOOD_SG_TF + OUTPUT}, NET)
    assert check_source(repo, CONFIG).status == "PASS"


@pytest.mark.parametrize("target", ["data.aws_security_group.x.id", '"sg-0abc"', "var.sg"])
def test_rule_elsewhere_that_cannot_be_traced_is_unknown(tmp_path: Path, target: str) -> None:
    files = {"main.tf": CALL + _rule_tf(target), "net/main.tf": GOOD_SG_TF + OUTPUT}
    assert check_source(_repo(tmp_path, files, NET), CONFIG).status == "UNKNOWN"


def test_remote_module_given_the_group_is_unknown(tmp_path: Path) -> None:
    root = CALL + (
        'module "rules" {\n  source = "example/rules/aws"\n  security_group_id = module.net.sg_id\n}\n'
    )
    repo = _repo(tmp_path, {"main.tf": root, "net/main.tf": GOOD_SG_TF + OUTPUT}, NET)
    assert check_source(repo, CONFIG).status == "UNKNOWN"


def test_module_tree_ignores_sources_outside_the_repo(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (tmp_path / "out").mkdir()
    (repo / "main.tf").write_text('module "x" {\n  source = "../out"\n}\n', encoding="utf-8")
    tree = read_tree(repo, repo)
    assert [i.path for i in tree.instances] == [()]
    assert len(tree.remote) == 1


# --- #103 plan


def test_plan_rule_in_child_module_named_through_variable_is_block(tmp_path: Path) -> None:
    """A new group: its id isn't known, so only the configuration says which group it is."""
    repo = _repo(tmp_path, {"main.tf": CALL, "net/main.tf": GOOD_SG_TF}, NET)
    rule = {
        "address": "module.rules.aws_vpc_security_group_ingress_rule.ssh[0]",
        "type": "aws_vpc_security_group_ingress_rule",
        "mode": "managed",
        "change": {
            "actions": ["create"],
            "after": {
                "cidr_ipv4": "0.0.0.0/0",
                "from_port": 22,
                "to_port": 22,
                "ip_protocol": "tcp",
            },
            "after_unknown": {"security_group_id": True},
        },
    }
    plan = _plan(rule)

    def refs(*names: str) -> dict[str, Any]:
        return {"references": list(names)}

    plan["configuration"] = {
        "root_module": {
            "module_calls": {
                "net": {
                    "module": {
                        "outputs": {
                            "sg_id": {
                                "expression": refs(
                                    "aws_security_group.web.id", "aws_security_group.web"
                                )
                            }
                        }
                    }
                },
                "rules": {
                    "expressions": {"target": refs("module.net.sg_id", "module.net")},
                    "module": {
                        "resources": [
                            {
                                "address": "aws_vpc_security_group_ingress_rule.ssh",
                                "expressions": {"security_group_id": refs("var.target")},
                            }
                        ]
                    },
                },
            }
        }
    }
    assert check_plan(plan, repo, CONFIG).status == "BLOCK"


# --- #104


def test_plan_pure_move_is_unknown_until_the_contract_follows(tmp_path: Path) -> None:
    same = [_ingress(["10.0.4.0/24"])]
    new = "module.net.aws_security_group.web"
    change = _sg_change(same, address=new, actions=["no-op"], previous=SG)
    files = {"main.tf": CALL, "net/main.tf": GOOD_SG_TF}
    old = check_plan(_plan(change), _repo(tmp_path / "a", files, NETWORK), CONFIG)
    assert old.status == "UNKNOWN"
    assert "set `resource: module.net.aws_security_group.web`" in old.results[0].reasons[-1]
    assert check_plan(_plan(change), _repo(tmp_path / "b", files, NET), CONFIG).status == "PASS"


@pytest.mark.parametrize("cidr, status", [("0.0.0.0/0", "BLOCK"), ("10.0.4.0/24", "UNKNOWN")])
def test_source_follows_moved_block(tmp_path: Path, cidr: str, status: str) -> None:
    root = CALL + (
        "moved {\n  from = aws_security_group.web\n  to   = module.net.aws_security_group.web\n}\n"
    )
    body = GOOD_SG_TF.replace('"10.0.4.0/24"', f'"10.0.4.0/24", "{cidr}"')
    repo = _repo(tmp_path, {"main.tf": root, "net/main.tf": body}, NETWORK)
    assert check_source(repo, CONFIG).status == status
    assert check_source(repo, CONFIG, [repo / "main.tf"]).status == "UNKNOWN"


# --- #105 plan

APP = {**IAM, "principals": ["role/app"]}
OWN = "arn:aws:iam::123456789012:policy/app"
OTHER = "arn:aws:iam::123456789012:policy/other"
POLICY_TF = 'resource "aws_iam_policy" "app" {}\n'


def _attach(
    after: dict[str, Any] | None,
    *,
    before: dict[str, Any] | None = None,
    rtype: str = "aws_iam_role_policy_attachment",
    unknown: dict[str, Any] | None = None,
    actions: list[str] | None = None,
) -> dict[str, Any]:
    default = ["create"] if before is None else ["delete"] if after is None else ["update"]
    return {
        "address": f"{rtype}.x",
        "type": rtype,
        "mode": "managed",
        "change": {
            "actions": actions or default,
            "before": before,
            "after": after,
            "after_unknown": unknown or {},
        },
    }


def _policy(actions: str, address: str = "aws_iam_policy.other") -> dict[str, Any]:
    doc = {"Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}]}
    return {
        "address": address,
        "type": "aws_iam_policy",
        "mode": "managed",
        "change": {
            "actions": ["update"],
            "before": {"arn": OTHER},
            "after": {"arn": OTHER, "policy": json.dumps(doc)},
            "after_unknown": {},
        },
    }


ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
READ = "arn:aws:iam::aws:policy/ReadOnlyAccess"
INLINE_ALL = json.dumps({"Statement": {"Effect": "Allow", "Action": "s3:*", "Resource": "*"}})


@pytest.mark.parametrize(
    ("changes", "status"),
    [
        ([_attach({"role": "app", "policy_arn": ADMIN})], "BLOCK"),
        ([_attach({"role": "app", "policy_arn": READ})], "UNKNOWN"),
        ([_attach({"role": "web", "policy_arn": ADMIN})], "PASS"),
        ([_attach({"role": "app", "policy_arn": OWN})], "PASS"),
        ([_attach({"role": "app", "policy_arn": OTHER}), _policy("s3:*")], "BLOCK"),
        ([_attach({"role": "app", "policy_arn": OTHER}), _policy("sqs:SendMessage")], "PASS"),
        (
            [
                _attach(
                    {"role": "app", "policy_arn": OTHER},
                    before={"role": "app", "policy_arn": OTHER},
                    actions=["no-op"],
                ),
                _policy("*"),
            ],
            "BLOCK",
        ),
        ([_attach({"role": "app", "policy": INLINE_ALL}, rtype="aws_iam_role_policy")], "BLOCK"),
        (
            [
                _attach(
                    {"roles": ["web", "app"], "policy_arn": ADMIN},
                    rtype="aws_iam_policy_attachment",
                )
            ],
            "BLOCK",
        ),
        ([_attach({"policy_arn": ADMIN}, unknown={"role": True})], "UNKNOWN"),
        ([_attach({"role": "app"}, unknown={"policy_arn": True})], "UNKNOWN"),
        ([_attach(None, before={"role": "app", "policy_arn": OWN})], "UNKNOWN"),
        (
            [
                _attach(
                    {"name": "app", "managed_policy_arns": [READ, ADMIN]},
                    before={"name": "app", "managed_policy_arns": [READ]},
                    rtype="aws_iam_role",
                )
            ],
            "BLOCK",
        ),
    ],
    ids=[
        "admin",
        "managed-unreadable",
        "another-role",
        "own-policy",
        "wide-policy",
        "narrow-policy",
        "attached-policy-widened",
        "inline",
        "many-roles",
        "role-at-apply",
        "policy-at-apply",
        "detached",
        "role-managed-arns",
    ],
)
def test_plan_attachment(tmp_path: Path, changes: list[dict[str, Any]], status: str) -> None:
    repo = _repo(tmp_path, {"main.tf": POLICY_TF}, APP)
    result = check_plan(_plan(*changes), repo, CONFIG)
    assert result.status == status, result.to_dict()


def test_reviewed_policy_is_accepted(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {"main.tf": POLICY_TF}, {**APP, "reviewed_policies": [READ]})
    change = _attach({"role": "app", "policy_arn": READ})
    assert check_plan(_plan(change), repo, CONFIG).status == "PASS"


def test_reviewed_policies_stay_out_of_the_file_until_used() -> None:
    contract = IamContract.model_validate(APP)
    assert "reviewed_policies" not in dump(contract)
    assert READ in dump(contract.model_copy(update={"reviewed_policies": [READ]}))


# --- #105 source

APP_TF = """resource "aws_iam_policy" "app" {
  policy = jsonencode({
    Statement = [{ Effect = "Allow", Action = ["s3:GetObject"], Resource = "*" }]
  })
}

resource "aws_iam_role" "app" {
  name = NAME
}

resource "aws_iam_role" "web" {
  name = "${var.env}-web"
}

resource "aws_iam_role_policy_attachment" "app" {
  role       = aws_iam_role.app.name
  policy_arn = aws_iam_policy.app.arn
}
"""


def _extra(role: str, arn: str) -> str:
    return (
        'resource "aws_iam_role_policy_attachment" "extra" {\n'
        f"  role       = {role}\n  policy_arn = {arn}\n}}\n"
    )


@pytest.mark.parametrize("name", ['"app"', '"${var.env}-app"'])
@pytest.mark.parametrize(
    ("role", "arn", "status"),
    [
        ("aws_iam_role.app.name", f'"{ADMIN}"', "BLOCK"),
        ("aws_iam_role.app.name", f'"{READ}"', "UNKNOWN"),
        ("aws_iam_role.app.name", "var.arn", "UNKNOWN"),
        ("aws_iam_role.web.name", f'"{ADMIN}"', "PASS"),
        ("each.value", f'"{ADMIN}"', "UNKNOWN"),
        ("aws_iam_role.app.name", "aws_iam_policy.app.arn", "PASS"),
    ],
)
def test_source_attachment(tmp_path: Path, name: str, role: str, arn: str, status: str) -> None:
    files = {"main.tf": APP_TF.replace("NAME", name), "extra.tf": _extra(role, arn)}
    repo = _repo(tmp_path, files, APP)
    for wanted in (None, [repo / "extra.tf"]):
        result = check_source(repo, CONFIG, wanted)
        assert result.status == status, result.to_dict()


def test_source_role_without_a_literal_name_may_be_the_contracted_one(tmp_path: Path) -> None:
    """The code doesn't show what the contracted policy is attached to."""
    tf = APP_TF.split('resource "aws_iam_role_policy_attachment"')[0].replace("NAME", '"x"')
    repo = _repo(tmp_path, {"main.tf": tf + _extra("aws_iam_role.web.name", f'"{ADMIN}"')}, APP)
    assert check_source(repo, CONFIG).status == "UNKNOWN"


def test_source_inline_policy_on_the_role_is_block(tmp_path: Path) -> None:
    inline = """resource "aws_iam_role_policy" "more" {
  role   = aws_iam_role.app.id
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
}
"""
    repo = _repo(tmp_path, {"main.tf": APP_TF.replace("NAME", '"app"') + inline}, APP)
    assert check_source(repo, CONFIG).status == "BLOCK"


def test_source_role_with_a_heredoc_still_shows_its_managed_policies(tmp_path: Path) -> None:
    role = f"""resource "aws_iam_role" "app" {{
  name                = "app"
  managed_policy_arns = ["{ADMIN}"]
  assume_role_policy  = <<JSON
{{}}
JSON
}}
"""
    tf = APP_TF.split('resource "aws_iam_role"')[0] + role
    assert check_source(_repo(tmp_path, {"main.tf": tf}, APP), CONFIG).status == "UNKNOWN"


def test_module_call_with_a_heredoc_is_still_followed(tmp_path: Path) -> None:
    root = 'module "net" {\n  source = "./net"\n  note   = <<T\nx\nT\n}\n'
    files = {"main.tf": root, "net/main.tf": GOOD_SG_TF + _rule_tf("aws_security_group.web.id")}
    assert check_source(_repo(tmp_path, files, NET), CONFIG).status == "BLOCK"


# --- #110


def test_unconfirmed_internet_source_is_unknown_until_confirmed(tmp_path: Path) -> None:
    waiting = {"cidr": "203.0.113.7/32", "port": 22, "proto": "tcp"}
    rare_internal = {"cidr": "10.0.4.99/32", "port": 22, "proto": "tcp"}
    change = _sg_change([_ingress(["10.0.4.0/24", "203.0.113.7/32"])])
    held = {**NETWORK, "needs_review": [waiting, rare_internal]}
    result = check_plan(_plan(change), _repo(tmp_path / "a", {}, held), CONFIG)
    assert result.status == "UNKNOWN"
    assert len(result.results[0].reasons) == 1  # the internal source doesn't hold it
    done = {
        **NETWORK,
        "must_allow": [*NETWORK["must_allow"], waiting],  # type: ignore[misc]
        "needs_review": [rare_internal],
    }
    assert check_plan(_plan(change), _repo(tmp_path / "b", {}, done), CONFIG).status == "PASS"


def _http(client: str, refuse_drafts: bool = False) -> tuple[Any, list[dict[str, Any]]]:
    sent: list[dict[str, Any]] = []

    def handle(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        sent.append(payload)
        if refuse_drafts and payload.get("draft"):
            return httpx.Response(422, json={})
        return httpx.Response(
            201, json={"number": 1, "html_url": "", "iid": 1, "web_url": "", "source_branch": "h"}
        )

    http = httpx.Client(base_url="https://x", transport=httpx.MockTransport(handle))
    if client == "github":
        return GitHub("t", "acme/infra", http), sent
    return GitLab("t", "acme/infra", client=http), sent


def test_draft_pull_requests() -> None:
    gh, sent = _http("github")
    gh.create_pr("T", "B", "h", "main", draft=True)
    gh.create_pr("T", "B", "h", "main")
    assert [p.get("draft") for p in sent] == [True, None]

    gh, sent = _http("github", refuse_drafts=True)  # a plan without drafts still gets its PR
    assert gh.create_pr("T", "B", "h", "main", draft=True)["number"] == 1
    assert [p.get("draft") for p in sent] == [True, None]

    gl, sent = _http("gitlab")
    gl.create_pr("T", "B", "h", "main", draft=True)
    gl.update_pr(1, "T", "B", draft=False)  # confirmed on a later run: ready again
    assert [p["title"] for p in sent] == ["Draft: T", "T"]
