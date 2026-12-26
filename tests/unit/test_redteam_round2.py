"""Red-team round 2 for the contract gate: changes that are bad only in sum, that keep the
contracted resource's address but not its effect, or that come from a resource type or file form
the gate didn't look at. Same rule as round 1: what can't be judged is UNKNOWN, never PASS.

Synthetic values only: RFC 5737 / RFC 1918 addresses, public /8 numbers as ranges, account
123456789012.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st
from test_redteam_gate import (
    CFN,
    CFN_CONFIG,
    CFN_NETWORK,
    EVERYONE,
    GOOD_SG_TF,
    IAM,
    NETWORK,
    S3,
    _allow,
    _iam_plan,
    _ingress,
    _plan,
    _repo,
    _s3_policy,
    _sg_change,
)

from posturanet.gate import check_plan, check_source
from posturanet.models import Config

# These tests are about contracts; the exposure rules (FR-61) have their own in test_exposure.py.
CONFIG = Config.model_validate({"contracts": {"exposure": False}})
SG_TF = {"main.tf": GOOD_SG_TF}
IAM_TF = {"main.tf": 'resource "aws_iam_policy" "app" {}\n'}
APP = {**IAM, "principals": ["role/app"]}


def _rc(address: str, before: Any, after: Any, *actions: str, **unknown: bool) -> dict[str, Any]:
    if not actions:
        actions = ("create",) if before is None else ("update",)
    change = {"actions": [*actions], "before": before, "after": after, "after_unknown": unknown}
    rtype = address.split(".")[0]
    return {"address": address, "type": rtype, "mode": "managed", "change": change}


def _rule(name: Any, cidr: str, port: int = 22) -> dict[str, Any]:
    values = {
        "security_group_id": "sg-0abc",
        "ip_protocol": "tcp",
        "from_port": port,
        "to_port": port,
        "cidr_ipv6" if ":" in cidr else "cidr_ipv4": cidr,
    }
    return _rc(f'aws_vpc_security_group_ingress_rule.r["{name}"]', None, values)


def _live(*ingress: dict[str, Any]) -> dict[str, Any]:
    """The contracted group, unchanged by the plan."""
    return _sg_change(list(ingress) or [_ingress(["10.0.4.0/24"])], actions=["no-op"])


# --- network, plan


@pytest.mark.parametrize(
    "changes",
    [
        [_live(), *[_rule(i, f"{i}.0.0.0/8") for i in range(1, 224)]],
        [_live(), *[_rule(i, f"{i}.0.0.0/8") for i in (3, 5, 8)]],
        [_sg_change([_ingress(["10.0.4.0/24", "3.0.0.0/8"])]), _rule(1, "8.0.0.0/8")],
        [_live(_ingress(["10.0.4.0/24", "3.0.0.0/8"])), _rule(1, "8.0.0.0/8")],
    ],
    ids=["everything", "three", "with-inline", "with-live"],
)
def test_wide_range_split_over_resources_is_block(
    tmp_path: Path, changes: list[dict[str, Any]]
) -> None:
    res = check_plan(_plan(*changes), _repo(tmp_path, SG_TF, NETWORK), CONFIG)
    assert res.status == "BLOCK", res.to_dict()


def test_split_range_on_an_unnamed_group_is_unknown(tmp_path: Path) -> None:
    rules = [_rule(i, f"{i}.0.0.0/8") for i in (3, 5, 8)]
    for r in rules:
        del r["change"]["after"]["security_group_id"]
        r["change"]["after_unknown"] = {"security_group_id": True}
    repo = _repo(tmp_path, SG_TF, NETWORK)
    assert check_plan(_plan(_live(), *rules), repo, CONFIG).status == "UNKNOWN"


def test_separate_rules_that_open_nothing_still_pass(tmp_path: Path) -> None:
    repo = _repo(tmp_path, SG_TF, NETWORK)
    web = [_rule(i, f"{i}.0.0.0/8", port=443) for i in (3, 5, 8)]  # not the denied port
    assert check_plan(_plan(_live(), *web), repo, CONFIG).status == "PASS"
    # The group is already open: an internal rule on the same port isn't what opened it.
    already = _live(_ingress(["10.0.4.0/24", "0.0.0.0/0"]))
    assert check_plan(_plan(already, _rule(1, "10.1.0.0/16")), repo, CONFIG).status == "PASS"


@pytest.mark.parametrize(
    "change",
    [
        _rc(
            "aws_vpc_security_group_rules_exclusive.x",
            None,
            {"security_group_id": "sg-0abc", "ingress_rule_ids": []},
        ),
        _rc(
            "aws_security_group.copy",
            {"id": "sg-0abc", "ingress": []},
            {"id": "sg-0abc", "ingress": [_ingress(["0.0.0.0/0"])]},
        ),
        _rc("aws_default_security_group.d", None, {"id": "sg-0abc", "ingress": []}),
        _rc("awscc_ec2_security_group.x", {"group_id": "sg-0abc"}, {"group_id": "sg-0abc"}),
    ],
    ids=["rules-exclusive", "imported-twice", "default-group", "cloud-control"],
)
def test_another_resource_that_owns_the_group_is_unknown(
    tmp_path: Path, change: dict[str, Any]
) -> None:
    repo = _repo(tmp_path, SG_TF, NETWORK)
    assert check_plan(_plan(_live(), change), repo, CONFIG).status == "UNKNOWN"


@pytest.mark.parametrize(("port", "status"), [(0, "BLOCK"), (22, "BLOCK"), (443, "PASS")])
def test_must_deny_on_every_protocol(tmp_path: Path, port: int, status: str) -> None:
    deny = {**NETWORK, "must_deny": [{"cidr": "0.0.0.0/0", "port": port, "proto": "-1"}]}
    opened = _sg_change([_ingress(["10.0.4.0/24", "0.0.0.0/0"])])
    assert check_plan(_plan(opened), _repo(tmp_path, SG_TF, deny), CONFIG).status == status


# --- IAM, plan


@pytest.mark.parametrize(
    ("actions", "status"),
    [
        ([f"s3:{c}*" for c in "abcdefghijklmnopqrstuvwxyz"], "UNKNOWN"),
        (["s3:Get*", "s3:Put*", "s3:Delete*", "s3:List*"], "UNKNOWN"),
        (["s3:*t*"], "UNKNOWN"),
        (["iam:AttachRolePolicy"], "UNKNOWN"),
        (["iam:*"], "UNKNOWN"),
        (["s3:Get*"], "PASS"),
        (["s3:ListBucket", "ec2:Describe*", "iam:GetRole"], "PASS"),
    ],
    ids=["by-letter", "by-verb", "contains", "self-grant", "all-iam", "one-verb", "narrow"],
)
def test_wildcard_brought_back_in_pieces(tmp_path: Path, actions: list[str], status: str) -> None:
    res = check_plan(_iam_plan(_allow(actions)), _repo(tmp_path, IAM_TF, IAM), CONFIG)
    assert res.status == status, res.to_dict()


def test_wide_grant_the_policy_already_had_is_not_this_change(tmp_path: Path) -> None:
    plan = _iam_plan(_allow(["iam:PutRolePolicy", "s3:ListBucket"]))
    change = plan["resource_changes"][0]["change"]
    change["before"] = {"policy": json.dumps(_allow("iam:PutRolePolicy"))}
    assert check_plan(plan, _repo(tmp_path, IAM_TF, IAM), CONFIG).status == "PASS"


@pytest.mark.parametrize(
    "extra",
    [
        {"effect": "Allow", "action": "s3:*", "resource": "*"},
        {"Effect": "allow", "Action": "s3:*", "Resource": "*"},
        "not a statement",
    ],
    ids=["element-case", "effect-case", "text"],
)
def test_policy_parts_that_would_be_skipped_are_unknown(tmp_path: Path, extra: Any) -> None:
    doc = _allow("s3:ListBucket")
    doc["Statement"].append(extra)
    assert check_plan(_iam_plan(doc), _repo(tmp_path, IAM_TF, IAM), CONFIG).status == "UNKNOWN"


WIDE = json.dumps(_allow("s3:*"))


@pytest.mark.parametrize(
    ("change", "status"),
    [
        (
            _rc(
                "aws_iam_role.app",
                {"name": "app"},
                {"name": "app", "permissions_boundary": "arn:aws:iam::aws:policy/ReadOnlyAccess"},
            ),
            "UNKNOWN",
        ),
        (_rc("aws_iam_role.app", {"name": "app"}, None, "delete"), "UNKNOWN"),
        (
            _rc("awscc_iam_role_policy.x", None, {"role_name": "app", "policy_document": WIDE}),
            "UNKNOWN",
        ),
        (
            _rc("awscc_iam_managed_policy.x", None, {"roles": ["app"], "policy_document": WIDE}),
            "UNKNOWN",
        ),
        (_rc("awscc_iam_role_policy.x", None, {"role_name": "other"}), "PASS"),
        (_rc("aws_iam_role.app", {"name": "app"}, {"name": "app", "description": "x"}), "PASS"),
    ],
    ids=["boundary", "deleted", "cc-inline", "cc-managed", "cc-other-role", "harmless"],
)
def test_changes_to_a_contracted_principal(
    tmp_path: Path, change: dict[str, Any], status: str
) -> None:
    res = check_plan(_plan(change), _repo(tmp_path, IAM_TF, APP), CONFIG)
    assert res.status == status, res.to_dict()


# --- S3, plan

PAB = "aws_s3_bucket_public_access_block.assets"
FLAGS = dict.fromkeys(
    ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"),
    True,
)
OURS = {"bucket": "acme-assets", **FLAGS}
OPEN_DOC = json.dumps({"Version": "2012-10-17", "Statement": [EVERYONE]})


@pytest.mark.parametrize(
    ("change", "status"),
    [
        (_rc(PAB, OURS, {**OURS, "bucket": "other"}, "delete", "create"), "BLOCK"),
        (_rc(PAB, OURS, {**FLAGS}, "delete", "create", bucket=True), "UNKNOWN"),
        (_rc(PAB, OURS, OURS, "delete", "create"), "PASS"),
        (
            _rc(
                "awscc_s3_bucket_policy.p",
                None,
                {"bucket": "acme-assets", "policy_document": OPEN_DOC},
            ),
            "BLOCK",
        ),
        (
            _rc(
                "aws_s3_bucket.b",
                {"bucket": "acme-assets"},
                {"bucket": "acme-assets", "policy": OPEN_DOC},
            ),
            "BLOCK",
        ),
        (
            _rc("awscc_s3_bucket.b", {"bucket_name": "acme-assets"}, {"bucket_name": "x"}),
            "UNKNOWN",
        ),
        (_s3_policy({**EVERYONE, "Principal": {"aws": "*"}}), "UNKNOWN"),
    ],
    ids=["rebound", "maybe-rebound", "same", "cc-policy", "bucket-policy", "cc-bucket", "case"],
)
def test_s3_side_doors(tmp_path: Path, change: dict[str, Any], status: str) -> None:
    res = check_plan(_plan(change), _repo(tmp_path, {"main.tf": ""}, S3), CONFIG)
    assert res.status == status, res.to_dict()


# --- source


def _with(line: str, text: str = GOOD_SG_TF) -> str:
    return text.replace("{\n", "{\n  " + line + "\n", 1)


@pytest.mark.parametrize(
    ("line", "status"),
    [
        ("count = 0", "UNKNOWN"),
        ("count = 1 - 1", "UNKNOWN"),
        ("for_each = {}", "UNKNOWN"),
        ("for_each = toset([])", "UNKNOWN"),
        ("count = 1", "PASS"),
        ("count = var.enabled ? 1 : 0", "PASS"),  # a known limit: variables aren't followed
        ('for_each = toset(["a"])', "PASS"),
    ],
)
def test_source_resource_switched_off(tmp_path: Path, line: str, status: str) -> None:
    repo = _repo(tmp_path, {"main.tf": _with(line)}, NETWORK)
    assert check_source(repo, CONFIG).status == status


def test_source_module_call_switched_off(tmp_path: Path) -> None:
    contract = {**NETWORK, "resource": "module.net.aws_security_group.web"}
    call = 'module "net" {\n  source = "./net"\n  count  = 0\n}\n'
    repo = _repo(tmp_path, {"main.tf": call, "net/main.tf": GOOD_SG_TF}, contract)
    assert check_source(repo, CONFIG).status == "UNKNOWN"
    assert check_source(repo, CONFIG, [repo / "main.tf"]).status == "UNKNOWN"


def _rule_tf(name: str, cidr: str, group: str = "aws_security_group.web.id") -> str:
    return (
        f'resource "aws_vpc_security_group_ingress_rule" "{name}" {{\n'
        f'  security_group_id = {group}\n  cidr_ipv4 = "{cidr}"\n  from_port = 22\n'
        '  to_port = 22\n  ip_protocol = "tcp"\n}\n'
    )


@pytest.mark.parametrize(
    ("text", "status"),
    [
        ("\ufeff" + _rule_tf("open", "0.0.0.0/0"), "BLOCK"),
        ("".join(_rule_tf(f"r{i}", f"{i}.0.0.0/8", "var.sg") for i in (3, 5, 8)), "UNKNOWN"),
        (_rule_tf("one", "3.0.0.0/8", "var.sg"), "PASS"),
        (
            'module "r" {\n  source = "example/r/aws"\n  sg_id = aws_security_group.web.id\n}\n',
            "UNKNOWN",
        ),
        (
            'module "r" {\n  source = "example/r/aws"\n'
            "  source_security_group_id = aws_security_group.web.id\n}\n",
            "PASS",
        ),
        (
            'resource "aws_vpc_security_group_rules_exclusive" "x" {\n'
            "  security_group_id = aws_security_group.web.id\n  ingress_rule_ids = []\n}\n",
            "UNKNOWN",
        ),
    ],
    ids=["byte-order-mark", "split", "one-narrow", "remote-module", "as-source", "exclusive"],
)
def test_source_beside_the_group(tmp_path: Path, text: str, status: str) -> None:
    repo = _repo(tmp_path, {**SG_TF, "x.tf": text}, NETWORK)
    assert check_source(repo, CONFIG).status == status
    assert check_source(repo, CONFIG, [repo / "x.tf"]).status == status


def _block_tf(name: str = "assets", bucket: str = '"acme-assets"', on: str = "true") -> str:
    flags = "".join(f"  {f} = {on}\n" for f in FLAGS)
    return f'resource "aws_s3_bucket_public_access_block" "{name}" {{\n  bucket = {bucket}\n{flags}}}\n'


OPEN_TF = """resource "aws_s3_bucket_policy" "p" {
  bucket = "acme-assets"
  policy = jsonencode({
    Statement = [{ Effect = "Allow", Principal = "*", Action = "s3:GetObject", Resource = "*" }]
  })
}
"""
IN_CHILD = 'module "p" {\n  source = "./p"\n  bucket = "acme-assets"\n}\n'
BUCKETS = (
    'resource "aws_s3_bucket" "ours" {\n  bucket_prefix = "acme"\n}\n'
    'resource "aws_s3_bucket" "other" {\n  bucket_prefix = "other"\n}\n'
)


@pytest.mark.parametrize(
    ("files", "status"),
    [
        ({"main.tf": _block_tf()}, "PASS"),
        ({"main.tf": _block_tf(bucket='"other"')}, "BLOCK"),
        ({"main.tf": _block_tf() + _block_tf("second", on="false")}, "UNKNOWN"),
        ({"main.tf": _block_tf() + _block_tf("second", '"other"', "false")}, "PASS"),
        ({"main.tf": _block_tf() + IN_CHILD, "p/main.tf": OPEN_TF}, "BLOCK"),
        (
            {
                "main.tf": _block_tf() + IN_CHILD,
                "p/main.tf": OPEN_TF.replace('"acme-assets"', "var.bucket"),
            },
            "BLOCK",
        ),
        (
            {
                "main.tf": BUCKETS
                + _block_tf(bucket="aws_s3_bucket.ours.id")
                + OPEN_TF.replace('"acme-assets"', "aws_s3_bucket.ours.id")
            },
            "BLOCK",
        ),
        (
            {
                "main.tf": BUCKETS
                + _block_tf(bucket="aws_s3_bucket.ours.id")
                + OPEN_TF.replace('"acme-assets"', "aws_s3_bucket.other.id")
            },
            "PASS",
        ),
        (
            {"main.tf": _block_tf() + OPEN_TF.replace("aws_s3", "awscc_s3", 1)},
            "UNKNOWN",
        ),
    ],
    ids=[
        "good",
        "rebound",
        "second-block",
        "block-of-another-bucket",
        "policy-in-child",
        "policy-through-variable",
        "policy-same-reference",
        "policy-of-another-bucket",
        "cc-policy",
    ],
)
def test_source_s3_side_doors(tmp_path: Path, files: dict[str, str], status: str) -> None:
    res = check_source(_repo(tmp_path, files, S3), CONFIG)
    assert res.status == status, res.to_dict()


# --- CloudFormation

CFN_IAM = {**APP, "resource": "cfn.net.App"}
POLICY = """  %s:
    Type: AWS::IAM::ManagedPolicy
    Properties:
      Roles: [%s]
      PolicyDocument:
        Statement: [{Effect: Allow, Action: '%s', Resource: '*'}]
"""
BASE = "Resources:\n" + POLICY % ("App", "app", "s3:GetObject")
ROLE = "  R:\n    Type: AWS::IAM::Role\n    Properties:\n      RoleName: %s\n"
ADMIN = "      ManagedPolicyArns: [%s]\n"


@pytest.mark.parametrize(
    ("template", "status"),
    [
        (BASE, "PASS"),
        (BASE + POLICY % ("Extra", "app", "s3:*"), "BLOCK"),
        (BASE + POLICY % ("Extra", "other", "s3:*"), "PASS"),
        (BASE + POLICY % ("Extra", "!Ref Who", "s3:*"), "UNKNOWN"),
        (
            BASE + ROLE % "app" + ADMIN % "'arn:aws:iam::aws:policy/AdministratorAccess'",
            "BLOCK",
        ),
        (
            BASE.replace("[app]", "[!Ref R]")
            + ROLE % "x"
            + ADMIN % "!Sub 'arn:${AWS::Partition}:iam::aws:policy/AdministratorAccess'",
            "BLOCK",
        ),
        (BASE + ROLE % "app" + ADMIN % "!Ref Given", "UNKNOWN"),
        (
            BASE + ROLE % "other" + ADMIN % "'arn:aws:iam::aws:policy/AdministratorAccess'",
            "PASS",
        ),
    ],
    ids=["good", "extra", "other", "who", "admin", "admin-by-ref", "parameter", "other-admin"],
)
def test_cfn_other_policies_on_the_principal(tmp_path: Path, template: str, status: str) -> None:
    res = check_source(_repo(tmp_path, {"net.yaml": template}, CFN_IAM), CFN_CONFIG)
    assert res.status == status, res.to_dict()


@pytest.mark.parametrize(
    ("condition", "status"),
    [("!Equals [a, b]", "UNKNOWN"), ("!Equals [a, a]", "PASS"), ("!Equals [!Ref Env, x]", "PASS")],
    ids=["never", "always", "parameter"],
)
def test_cfn_group_switched_off(tmp_path: Path, condition: str, status: str) -> None:
    sg = "    Type: AWS::EC2::SecurityGroup\n"
    template = f"Conditions:\n  On: {condition}\n" + CFN.replace(sg, sg + "    Condition: On\n")
    repo = _repo(tmp_path, {"net.yaml": template}, CFN_NETWORK)
    assert check_source(repo, CFN_CONFIG).status == status


# --- random disguises of one bad change: none may PASS


@st.composite
def _pieces(draw: st.DrawFn) -> list[str]:
    """The IPv4 internet cut into random ranges that add up to all of it."""
    todo, out = [(0, 0)], []
    while todo:
        address, length = todo.pop()
        if length < 3 or (length < 9 and draw(st.integers(0, 9)) == 0):
            todo += [(address, length + 1), (address | 1 << (31 - length), length + 1)]
        else:
            out.append(".".join(str(address >> s & 255) for s in (24, 16, 8, 0)) + f"/{length}")
    return out


@settings(max_examples=60, deadline=None, suppress_health_check=list(HealthCheck))
@given(data=st.data(), pieces=_pieces())
def test_random_split_of_the_internet_is_never_pass(data: st.DataObject, pieces: list[str]) -> None:
    """Pieces go to the group's own rules or to separate resources, in any order, under any
    protocol or port range that includes tcp/22."""
    order = data.draw(st.permutations(pieces))
    cut = data.draw(st.integers(0, len(order)))
    shapes = st.sampled_from([("tcp", 22, 22), ("6", 0, 65535), ("-1", -1, -1), ("TCP", 20, 25)])
    inline, separate = [_ingress(["10.0.4.0/24"])], []
    for i, cidr in enumerate(order):
        proto, low, high = data.draw(shapes)
        if i < cut:
            inline.append(
                {**_ingress([cidr]), "protocol": proto, "from_port": low, "to_port": high}
            )
            continue
        rc = _rule(i, cidr)
        rc["change"]["after"] |= {"ip_protocol": proto, "from_port": low, "to_port": high}
        separate.append(rc)
    group = _sg_change(inline) if cut else _live()
    changes = data.draw(st.permutations([group, *separate]))
    with tempfile.TemporaryDirectory() as tmp:
        res = check_plan(_plan(*changes), _repo(Path(tmp), SG_TF, NETWORK), CONFIG)
    assert res.status == "BLOCK", res.to_dict()
