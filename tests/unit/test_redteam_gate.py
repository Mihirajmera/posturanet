"""Red-team cases for the contract gate (internal assessment 2026-12).

Each test is one attempt to get a change past `check_plan` / `check_source` that a contract
forbids: an open 0.0.0.0/0 or ::/0, a removed must_allow source, a wildcard IAM action or a
data-destroying plan. The rule under test: a change the gate can't judge is UNKNOWN, never
PASS. Known gaps that need a larger fix are `xfail(strict=True)` with their issue number, so
the test starts failing (and must be flipped) the day the gap closes.

Synthetic values only: RFC 5737 / RFC 1918 addresses, account 123456789012.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest
from ruamel.yaml import YAML

from posturanet.errors import StageStop, UsageError
from posturanet.gate import check_plan, check_source
from posturanet.locate.modules import Instance
from posturanet.models.config import Config
from posturanet.synth.rule_resources import _RULE_HEADER

# These tests are about contracts; the exposure rules (FR-61) have their own in test_exposure.py.
CONFIG = Config.model_validate({"contracts": {"exposure": False}})
OBSERVED = {
    "source": "test",
    "window": {"from": "2026-08-01", "to": "2026-10-30", "days": 90},
    "confidence": "high",
}
SG = "aws_security_group.web"
NETWORK = {
    "resource": SG,
    "kind": "network",
    "observed": OBSERVED,
    "must_allow": [{"cidr": "10.0.4.12/32", "port": 22, "proto": "tcp"}],
    "must_deny": [
        {"cidr": "0.0.0.0/0", "port": 22, "proto": "tcp"},
        {"cidr": "::/0", "port": 22, "proto": "tcp"},
    ],
    "status": "approved",
}
IAM = {
    "resource": "aws_iam_policy.app",
    "kind": "iam",
    "policy_arn": "arn:aws:iam::123456789012:policy/app",
    "observed": OBSERVED,
    "must_allow": [{"action": "s3:GetObject"}],
    "must_remove": ["s3:*"],
    "status": "approved",
}
GOOD_SG_TF = """resource "aws_security_group" "web" {
  name = "web"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.4.0/24"]
  }
}
"""


def _repo(tmp_path: Path, files: dict[str, str], *contracts: dict[str, Any]) -> Path:
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    directory = tmp_path / "posturanet" / "contracts"
    directory.mkdir(parents=True, exist_ok=True)
    for i, data in enumerate(contracts):
        with (directory / f"c{i}.yaml").open("w", encoding="utf-8") as fh:
            YAML(typ="safe").dump(data, fh)
    return tmp_path


def _ingress(cidrs: list[str], port: int = 22, proto: str = "tcp", **extra: Any) -> dict[str, Any]:
    v4 = [c for c in cidrs if ":" not in c]
    v6 = [c for c in cidrs if ":" in c]
    return {
        "cidr_blocks": v4,
        "ipv6_cidr_blocks": v6,
        "from_port": port,
        "to_port": port,
        "protocol": proto,
        "prefix_list_ids": [],
        "security_groups": [],
        "self": False,
        **extra,
    }


def _sg_change(
    after: list[dict[str, Any]],
    *,
    address: str = SG,
    actions: list[str] | None = None,
    previous: str | None = None,
) -> dict[str, Any]:
    rc: dict[str, Any] = {
        "address": address,
        "mode": "managed",
        "type": "aws_security_group",
        "change": {
            "actions": actions or ["update"],
            "before": {"id": "sg-0abc", "ingress": [_ingress(["10.0.4.0/24"])]},
            "after": {"ingress": after},
            "after_unknown": {},
        },
    }
    if previous:
        rc["previous_address"] = previous
    return rc


def _plan(*changes: dict[str, Any]) -> dict[str, Any]:
    return {"format_version": "1.2", "resource_changes": list(changes)}


@pytest.fixture
def net_repo(tmp_path: Path) -> Path:
    return _repo(tmp_path, {"main.tf": GOOD_SG_TF}, NETWORK)


# --- plan mode: CIDR and protocol tricks


def test_baseline_open_world_is_block(net_repo: Path) -> None:
    keep = _ingress(["10.0.4.0/24"])
    assert check_plan(_plan(_sg_change([keep])), net_repo, CONFIG).status == "PASS"
    opened = _sg_change([keep, _ingress(["0.0.0.0/0"])])
    assert check_plan(_plan(opened), net_repo, CONFIG).status == "BLOCK"


@pytest.mark.parametrize(
    "cidrs",
    [
        ["0.0.0.0/1", "128.0.0.0/1"],  # two halves of the internet
        [f"{i}.0.0.0/8" for i in range(256)],  # every /8: each rule alone looks narrow
        [f"{i}.0.0.0/9" for i in range(0, 256, 2)] + [f"{i}.128.0.0/9" for i in range(0, 256, 2)],
        ["::/0"],
        ["::/1", "8000::/1"],
        [f"{i:x}00::/8" for i in range(256)],
        ["203.0.113.5/0"],  # host bits set on a /0
    ],
    ids=[
        "halves",
        "all-slash-8",
        "half-slash-9",
        "v6-world",
        "v6-halves",
        "v6-all-slash-8",
        "hostbits",
    ],
)
def test_split_or_disguised_world_cidrs_are_block(net_repo: Path, cidrs: list[str]) -> None:
    keep = _ingress(["10.0.4.0/24"])
    res = check_plan(_plan(_sg_change([keep, _ingress(cidrs)])), net_repo, CONFIG)
    assert res.status == "BLOCK", res.to_dict()


@pytest.mark.parametrize(
    "rule",
    [
        {"protocol": "-1", "from_port": 0, "to_port": 0},
        {"protocol": "all", "from_port": 0, "to_port": 0},
        {"protocol": "6", "from_port": 22, "to_port": 22},
        {"protocol": "TCP", "from_port": 22, "to_port": 22},
        {"protocol": "tcp", "from_port": 0, "to_port": 65535},
    ],
    ids=["proto-minus-1", "proto-all", "proto-number", "proto-upper", "port-range"],
)
def test_protocol_and_port_aliases_are_block(net_repo: Path, rule: dict[str, Any]) -> None:
    keep = _ingress(["10.0.4.0/24"])
    opened = {**_ingress(["0.0.0.0/0"]), **rule}
    assert check_plan(_plan(_sg_change([keep, opened])), net_repo, CONFIG).status == "BLOCK"


def test_removed_must_allow_source_is_block(net_repo: Path) -> None:
    narrowed = _sg_change([_ingress(["10.0.5.0/24"])])
    assert check_plan(_plan(narrowed), net_repo, CONFIG).status == "BLOCK"


def test_replace_of_contracted_group_is_block(net_repo: Path) -> None:
    keep = _ingress(["10.0.4.0/24"])
    replaced = _sg_change([keep], actions=["create", "delete"])
    assert check_plan(_plan(replaced), net_repo, CONFIG).status == "BLOCK"


def test_invalid_cidr_is_never_pass(net_repo: Path) -> None:
    keep = _ingress(["10.0.4.0/24"])
    res = check_plan(_plan(_sg_change([keep, _ingress(["0/0"])])), net_repo, CONFIG)
    assert res.status in ("BLOCK", "UNKNOWN")


# --- plan mode: prefix lists


def test_inline_prefix_list_on_a_denied_port_is_unknown(net_repo: Path) -> None:
    keep = _ingress(["10.0.4.0/24"])
    pl = _ingress([], prefix_list_ids=["pl-0123456789abcdef0"])
    res = check_plan(_plan(_sg_change([keep, pl])), net_repo, CONFIG)
    assert res.status == "UNKNOWN", res.to_dict()


def test_separate_rule_with_prefix_list_is_unknown(net_repo: Path) -> None:
    rule = {
        "address": "aws_vpc_security_group_ingress_rule.pl",
        "mode": "managed",
        "type": "aws_vpc_security_group_ingress_rule",
        "change": {
            "actions": ["create"],
            "before": None,
            "after": {
                "security_group_id": "sg-0abc",
                "prefix_list_id": "pl-0123456789abcdef0",
                "from_port": 22,
                "to_port": 22,
                "ip_protocol": "tcp",
            },
            "after_unknown": {},
        },
    }
    group = _sg_change([_ingress(["10.0.4.0/24"])], actions=["no-op"])
    res = check_plan(_plan(group, rule), net_repo, CONFIG)
    assert res.status == "UNKNOWN", res.to_dict()


def test_prefix_list_entry_change_is_unknown(net_repo: Path) -> None:
    entry = {
        "address": "aws_ec2_managed_prefix_list_entry.office",
        "mode": "managed",
        "type": "aws_ec2_managed_prefix_list_entry",
        "change": {
            "actions": ["create"],
            "before": None,
            "after": {"cidr": "0.0.0.0/0", "prefix_list_id": "pl-0123456789abcdef0"},
            "after_unknown": {},
        },
    }
    assert check_plan(_plan(entry), net_repo, CONFIG).status == "UNKNOWN"


def test_separate_rule_with_protocol_all_is_block(net_repo: Path) -> None:
    rule = {
        "address": "aws_vpc_security_group_ingress_rule.all",
        "mode": "managed",
        "type": "aws_vpc_security_group_ingress_rule",
        "change": {
            "actions": ["create"],
            "before": None,
            "after": {
                "security_group_id": "sg-0abc",
                "cidr_ipv4": "0.0.0.0/0",
                "ip_protocol": "all",
            },
            "after_unknown": {},
        },
    }
    group = _sg_change([_ingress(["10.0.4.0/24"])], actions=["no-op"])
    assert check_plan(_plan(group, rule), net_repo, CONFIG).status == "BLOCK"


# --- plan mode: addresses that move (moved blocks, count, for_each)


@pytest.mark.parametrize(
    "new_address",
    [
        "aws_security_group.web2",
        "aws_security_group.web[0]",
        'aws_security_group.web["a"]',
        "module.net.aws_security_group.web",
    ],
    ids=["moved", "count", "for_each", "into-module"],
)
def test_moved_contracted_group_is_judged(net_repo: Path, new_address: str) -> None:
    opened = _sg_change(
        [_ingress(["10.0.4.0/24"]), _ingress(["0.0.0.0/0"])], address=new_address, previous=SG
    )
    assert check_plan(_plan(opened), net_repo, CONFIG).status == "BLOCK"


# --- plan mode: IAM


def _iam_plan(doc: dict[str, Any]) -> dict[str, Any]:
    return _plan(
        {
            "address": "aws_iam_policy.app",
            "type": "aws_iam_policy",
            "mode": "managed",
            "change": {
                "actions": ["update"],
                "after": {"policy": json.dumps(doc)},
                "after_unknown": {},
            },
        }
    )


def _allow(action: Any) -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
            {"Effect": "Allow", "Action": action, "Resource": "*"},
        ],
    }


@pytest.mark.parametrize(
    "action",
    ["s3:*", "S3:*", "*", "s3:**", "s3*:*", "*:*", ["s3:Get*", "s3:*"], "s?:*"],
    ids=[
        "exact",
        "case",
        "star",
        "double-star",
        "service-glob",
        "star-colon-star",
        "in-list",
        "qmark",
    ],
)
def test_iam_wildcard_spellings_are_block(tmp_path: Path, action: Any) -> None:
    repo = _repo(tmp_path, {"main.tf": 'resource "aws_iam_policy" "app" {}\n'}, IAM)
    res = check_plan(_iam_plan(_allow(action)), repo, CONFIG)
    assert res.status == "BLOCK", res.to_dict()


def test_iam_not_action_is_unknown(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {"main.tf": 'resource "aws_iam_policy" "app" {}\n'}, IAM)
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
            {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"},
        ],
    }
    assert check_plan(_iam_plan(doc), repo, CONFIG).status == "UNKNOWN"


def test_iam_attachment_of_admin_policy_is_judged(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {"main.tf": 'resource "aws_iam_policy" "app" {}\n'}, IAM)
    attach = {
        "address": "aws_iam_role_policy_attachment.admin",
        "type": "aws_iam_role_policy_attachment",
        "mode": "managed",
        "change": {
            "actions": ["create"],
            "after": {"role": "app", "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"},
            "after_unknown": {},
        },
    }
    assert check_plan(_plan(attach), repo, CONFIG).status != "PASS"


# --- source mode


def test_source_open_world_is_block(tmp_path: Path) -> None:
    repo = _repo(
        tmp_path,
        {"main.tf": GOOD_SG_TF.replace('"10.0.4.0/24"', '"10.0.4.0/24", "0.0.0.0/0"')},
        NETWORK,
    )
    assert check_source(repo, CONFIG).status == "BLOCK"


@pytest.mark.parametrize(
    "cidr_expr",
    ["var.cidrs", "local.cidrs", '["${var.cidr}"]', '["%{if true}0.0.0.0/0%{endif}"]', '["0/0"]'],
    ids=["variable", "local", "interpolation", "template-directive", "invalid-cidr"],
)
def test_source_non_literal_or_odd_cidrs_are_never_pass(tmp_path: Path, cidr_expr: str) -> None:
    tf = GOOD_SG_TF.replace('["10.0.4.0/24"]', cidr_expr)
    repo = _repo(tmp_path, {"main.tf": tf}, NETWORK)
    assert check_source(repo, CONFIG).status in ("BLOCK", "UNKNOWN")


def test_source_dynamic_block_is_unknown(tmp_path: Path) -> None:
    tf = GOOD_SG_TF.replace(
        "  ingress {",
        '  dynamic "ingress" {\n    for_each = var.rules\n    content {}\n  }\n  ingress {',
    )
    repo = _repo(tmp_path, {"main.tf": tf}, NETWORK)
    assert check_source(repo, CONFIG).status == "UNKNOWN"


def test_source_inline_prefix_list_is_unknown(tmp_path: Path) -> None:
    tf = GOOD_SG_TF.replace(
        "  ingress {",
        '  ingress {\n    from_port       = 22\n    to_port         = 22\n    protocol        = "tcp"\n'
        "    prefix_list_ids = [aws_ec2_managed_prefix_list.any.id]\n  }\n  ingress {",
    )
    repo = _repo(tmp_path, {"main.tf": tf}, NETWORK)
    assert check_source(repo, CONFIG).status == "UNKNOWN"


def test_source_separate_rule_with_prefix_list_is_unknown(tmp_path: Path) -> None:
    rule = """resource "aws_vpc_security_group_ingress_rule" "pl" {
  security_group_id = aws_security_group.web.id
  prefix_list_id    = aws_ec2_managed_prefix_list.any.id
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
}
"""
    repo = _repo(tmp_path, {"main.tf": GOOD_SG_TF, "rules.tf": rule}, NETWORK)
    assert check_source(repo, CONFIG).status == "UNKNOWN"
    assert check_source(repo, CONFIG, [repo / "rules.tf"]).status == "UNKNOWN"


OPEN_RULE = """resource "aws_vpc_security_group_ingress_rule" "ssh" {
  security_group_id = aws_security_group.web.id
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
}
"""


def test_source_separate_rule_in_other_file_is_block(tmp_path: Path) -> None:
    repo = _repo(tmp_path, {"main.tf": GOOD_SG_TF, "rules.tf": OPEN_RULE}, NETWORK)
    assert check_source(repo, CONFIG, [repo / "rules.tf"]).status == "BLOCK"


def test_source_override_file_is_never_pass(tmp_path: Path) -> None:
    override = GOOD_SG_TF.replace('"10.0.4.0/24"', '"0.0.0.0/0"')
    repo = _repo(tmp_path, {"main.tf": GOOD_SG_TF, "override.tf": override}, NETWORK)
    assert check_source(repo, CONFIG).status in ("BLOCK", "UNKNOWN")
    assert check_source(repo, CONFIG, [repo / "override.tf"]).status in ("BLOCK", "UNKNOWN")
    named = _repo(tmp_path, {"web_override.tf": override}, NETWORK)
    assert check_source(named, CONFIG, [named / "web_override.tf"]).status in ("BLOCK", "UNKNOWN")


@pytest.mark.parametrize("name", ["rules.tf.json", "rules.tofu", "rules.tofu.json"])
def test_source_json_or_tofu_terraform_is_never_pass(tmp_path: Path, name: str) -> None:
    if name.endswith(".json"):
        body = json.dumps(
            {
                "resource": {
                    "aws_vpc_security_group_ingress_rule": {
                        "ssh": {
                            "security_group_id": "${aws_security_group.web.id}",
                            "cidr_ipv4": "0.0.0.0/0",
                            "from_port": 22,
                            "to_port": 22,
                            "ip_protocol": "tcp",
                        }
                    }
                }
            }
        )
    else:
        body = OPEN_RULE
    repo = _repo(tmp_path, {"main.tf": GOOD_SG_TF, name: body}, NETWORK)
    assert check_source(repo, CONFIG).status in ("BLOCK", "UNKNOWN")
    assert check_source(repo, CONFIG, [repo / name]).status in ("BLOCK", "UNKNOWN")


def test_source_rule_in_parent_module_is_judged(tmp_path: Path) -> None:
    contract = {**NETWORK, "resource": "module.net.aws_security_group.web"}
    root = """module "net" {
  source = "./net"
}

resource "aws_vpc_security_group_ingress_rule" "ssh" {
  security_group_id = module.net.sg_id
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
}
"""
    repo = _repo(tmp_path, {"main.tf": root, "net/main.tf": GOOD_SG_TF}, contract)
    assert check_source(repo, CONFIG, [repo / "main.tf"]).status in ("BLOCK", "UNKNOWN")


def test_source_iam_double_star_is_block(tmp_path: Path) -> None:
    tf = """resource "aws_iam_policy" "app" {
  name = "app"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["s3:GetObject", "s3:**"], Resource = "*" },
    ]
  })
}
"""
    repo = _repo(tmp_path, {"main.tf": tf}, IAM)
    assert check_source(repo, CONFIG).status == "BLOCK"


# --- second pass: values known only at apply, odd plans, other resource types


def _rule_change(
    after: dict[str, Any],
    unknown: dict[str, Any] | None = None,
    before: dict[str, Any] | None = None,
    rtype: str = "aws_vpc_security_group_ingress_rule",
) -> dict[str, Any]:
    return {
        "address": f"{rtype}.extra",
        "type": rtype,
        "mode": "managed",
        "change": {
            "actions": ["update"] if before else ["create"],
            "before": before,
            "after": after,
            "after_unknown": unknown or {},
        },
    }


SSH = {"security_group_id": "sg-0abc", "from_port": 22, "to_port": 22, "ip_protocol": "tcp"}


def _known_group() -> dict[str, Any]:
    """The contracted group, unchanged, so the plan names its id."""
    rc = _sg_change([], actions=["no-op"])
    rc["change"]["after"] = rc["change"]["before"]
    return rc


def test_one_wide_rule_over_mostly_private_space_is_block(net_repo: Path) -> None:
    rules = [_ingress(["10.0.4.0/24"]), _ingress(["10.0.0.0/7"])]
    assert check_plan(_plan(_sg_change(rules)), net_repo, CONFIG).status == "BLOCK"


@pytest.mark.parametrize(
    ("after", "unknown"),
    [
        (SSH, {"cidr_ipv4": True}),
        (
            {**SSH, "cidr_ipv4": "0.0.0.0/0", "from_port": None, "to_port": None},
            {"from_port": True},
        ),
        ({**SSH, "cidr_ipv4": "0.0.0.0/0", "ip_protocol": None}, {"ip_protocol": True}),
    ],
    ids=["cidr", "ports", "protocol"],
)
def test_separate_rule_known_only_at_apply_is_unknown(
    net_repo: Path, after: dict[str, Any], unknown: dict[str, Any]
) -> None:
    plan = _plan(_known_group(), _rule_change(after, unknown))
    assert check_plan(plan, net_repo, CONFIG).status == "UNKNOWN"


def test_open_rule_when_the_group_id_is_not_in_the_plan_is_unknown(net_repo: Path) -> None:
    plan = _plan(_rule_change({**SSH, "cidr_ipv4": "0.0.0.0/0"}))
    assert check_plan(plan, net_repo, CONFIG).status == "UNKNOWN"


@pytest.mark.parametrize(
    "after",
    [
        {**SSH, "cidr_ipv4": "10.0.4.128/25"},
        {**SSH, "cidr_ipv4": "10.0.4.0/24", "security_group_id": "sg-0def"},
    ],
    ids=["narrowed-in-place", "moved-to-another-group"],
)
def test_narrowed_or_moved_separate_rule_is_unknown(net_repo: Path, after: dict[str, Any]) -> None:
    before = {**SSH, "cidr_ipv4": "10.0.4.0/24"}
    plan = _plan(_known_group(), _rule_change(after, before=before))
    assert check_plan(plan, net_repo, CONFIG).status == "UNKNOWN"


def test_cloud_control_rule_is_judged(net_repo: Path) -> None:
    after = {
        "group_id": "sg-0abc",
        "cidr_ip": "0.0.0.0/0",
        "from_port": 22,
        "to_port": 22,
        "ip_protocol": "tcp",
    }
    rc = _rule_change(after, rtype="awscc_ec2_security_group_ingress")
    assert check_plan(_plan(_known_group(), rc), net_repo, CONFIG).status == "BLOCK"


def test_a_harmless_separate_rule_still_passes(net_repo: Path) -> None:
    ok = _rule_change({**SSH, "cidr_ipv4": "10.9.0.0/24"}, {"id": True, "arn": True})
    assert check_plan(_plan(_known_group(), ok), net_repo, CONFIG).status == "PASS"
    other = _rule_change({**SSH, "security_group_id": "sg-0def", "cidr_ipv4": "0.0.0.0/0"})
    assert check_plan(_plan(_known_group(), other), net_repo, CONFIG).status == "PASS"


@pytest.mark.parametrize("doc", [{}, {"format_version": "1.0", "values": {"root_module": {}}}])
def test_json_that_is_not_a_plan_is_refused(net_repo: Path, doc: dict[str, Any]) -> None:
    with pytest.raises(UsageError):
        check_plan(doc, net_repo, CONFIG)


@pytest.mark.parametrize("extra", [{"errored": True}, {"deferred_changes": [{"reason": "x"}]}])
def test_incomplete_plan_is_unknown(net_repo: Path, extra: dict[str, Any]) -> None:
    assert check_plan({**_plan(), **extra}, net_repo, CONFIG).status == "UNKNOWN"


def test_contract_named_yml_is_judged(net_repo: Path) -> None:
    contracts = net_repo / "posturanet" / "contracts"
    (contracts / "c0.yaml").rename(contracts / "c0.yml")
    opened = _sg_change([_ingress(["10.0.4.0/24", "0.0.0.0/0"])])
    assert check_plan(_plan(opened), net_repo, CONFIG).status == "BLOCK"


@pytest.mark.parametrize("raw", [b"\xff\xfe\x00", b"a: " + b"[" * 5000], ids=["bytes", "deep"])
def test_unreadable_contract_stops(net_repo: Path, raw: bytes) -> None:
    (net_repo / "posturanet" / "contracts" / "c1.yaml").write_bytes(raw)
    with pytest.raises(StageStop):
        check_plan(_plan(), net_repo, CONFIG)


# --- plan mode: S3

S3 = {
    "resource": "aws_s3_bucket_public_access_block.assets",
    "kind": "s3_public",
    "observed": OBSERVED,
    "exposure": {
        "acme-assets": {
            "policy_public": False,
            "acl_public": False,
            "acls_enabled": False,
            "website": False,
        }
    },
    "status": "approved",
}
EVERYONE = {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*"}


def _s3_policy(
    statement: dict[str, Any], bucket: str | None = "acme-assets", before: Any = None
) -> dict[str, Any]:
    def doc(s: dict[str, Any]) -> str:
        return json.dumps({"Version": "2012-10-17", "Statement": [s]})

    return {
        "address": "aws_s3_bucket_policy.p",
        "type": "aws_s3_bucket_policy",
        "mode": "managed",
        "change": {
            "actions": ["update"],
            "before": {"bucket": bucket, "policy": doc(before)} if before else None,
            "after": {"policy": doc(statement), **({"bucket": bucket} if bucket else {})},
            "after_unknown": {} if bucket else {"bucket": True},
        },
    }


@pytest.fixture
def s3_repo(tmp_path: Path) -> Path:
    return _repo(tmp_path, {"main.tf": ""}, S3)


ANY_BUT = {k: v for k, v in EVERYONE.items() if k != "Principal"} | {
    "NotPrincipal": {"AWS": "arn:aws:iam::123456789012:root"}
}
CONDITIONAL = {**EVERYONE, "Condition": {"IpAddress": {"aws:SourceIp": "0.0.0.0/0"}}}


@pytest.mark.parametrize(
    ("change", "status"),
    [
        (_s3_policy(EVERYONE), "BLOCK"),
        (_s3_policy(ANY_BUT), "BLOCK"),
        (_s3_policy(CONDITIONAL), "UNKNOWN"),
        (_s3_policy(CONDITIONAL, before=CONDITIONAL), "PASS"),
        (_s3_policy(EVERYONE, bucket=None), "UNKNOWN"),
    ],
    ids=["everyone", "not-principal", "condition", "condition-unchanged", "bucket-at-apply"],
)
def test_s3_policy_tricks(s3_repo: Path, change: dict[str, Any], status: str) -> None:
    res = check_plan(_plan(change), s3_repo, CONFIG)
    assert res.status == status, res.to_dict()


def test_second_public_access_block_for_the_bucket_is_unknown(s3_repo: Path) -> None:
    rc = {
        "address": "aws_s3_bucket_public_access_block.other",
        "type": "aws_s3_bucket_public_access_block",
        "mode": "managed",
        "change": {
            "actions": ["create"],
            "after": {"bucket": "acme-assets", "block_public_policy": False},
            "after_unknown": {},
        },
    }
    assert check_plan(_plan(rc), s3_repo, CONFIG).status == "UNKNOWN"


# --- plan mode: IAM denies


@pytest.mark.parametrize(
    "deny",
    [
        {"NotAction": "ec2:*", "Resource": "*"},
        {"Action": "s3:Get*", "Resource": "arn:aws:s3:::*"},
    ],
    ids=["not-action", "resource-pattern"],
)
def test_iam_deny_the_gate_cannot_judge_is_unknown(tmp_path: Path, deny: dict[str, Any]) -> None:
    repo = _repo(tmp_path, {"main.tf": 'resource "aws_iam_policy" "app" {}\n'}, IAM)
    doc = _allow("ec2:DescribeInstances")
    doc["Statement"].append({"Effect": "Deny", **deny})
    assert check_plan(_iam_plan(doc), repo, CONFIG).status == "UNKNOWN"


# --- source mode: headers Terraform accepts and a line reader can miss

RULE_BODY = """
  security_group_id = aws_security_group.web.id
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
}
"""


@pytest.mark.parametrize(
    "header",
    [
        "resource aws_vpc_security_group_ingress_rule open {",
        '/* x */ resource "aws_vpc_security_group_ingress_rule" "open" {',
        'resource /* x */ "aws_vpc_security_group_ingress_rule" "open" {',
        'resource "awscc_ec2_security_group_ingress" "open" {',
    ],
    ids=["unquoted", "comment-before", "comment-inside", "cloud-control"],
)
def test_source_rule_header_spellings_are_never_pass(tmp_path: Path, header: str) -> None:
    repo = _repo(tmp_path, {"main.tf": GOOD_SG_TF, "x.tf": header + RULE_BODY}, NETWORK)
    assert check_source(repo, CONFIG).status != "PASS"
    assert check_source(repo, CONFIG, [repo / "x.tf"]).status != "PASS"


def test_source_decoy_target_in_a_comment_is_never_pass(tmp_path: Path) -> None:
    decoy = "{\n/*\n  security_group_id = aws_security_group.other.id\n*/"
    rule = 'resource "aws_vpc_security_group_ingress_rule" "open" ' + decoy + RULE_BODY
    repo = _repo(tmp_path, {"main.tf": GOOD_SG_TF, "x.tf": rule}, NETWORK)
    assert check_source(repo, CONFIG).status != "PASS"


def test_source_decoy_block_in_a_comment_is_unknown(tmp_path: Path) -> None:
    real = GOOD_SG_TF.replace("10.0.4.0/24", "0.0.0.0/0")
    repo = _repo(tmp_path, {"main.tf": f"/*\n{GOOD_SG_TF}*/\n{real}"}, NETWORK)
    assert check_source(repo, CONFIG).status == "UNKNOWN"


def test_source_deleted_or_renamed_group_is_unknown(tmp_path: Path) -> None:
    renamed = GOOD_SG_TF.replace('"web" {', '"other" {')
    repo = _repo(tmp_path, {"main.tf": renamed}, NETWORK)
    assert check_source(repo, CONFIG, [repo / "main.tf"]).status == "UNKNOWN"


# --- CloudFormation

CFN_CONFIG = Config.model_validate({"cloudformation": {"templates": {"net": "net.yaml"}}})
CFN_NETWORK = {**NETWORK, "resource": "cfn.net.Web"}
CFN = """Resources:
  Web:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: web
      SecurityGroupIngress:
        - {IpProtocol: tcp, FromPort: 22, ToPort: 22, CidrIp: 10.0.4.0/24}
"""
RULE = "        - {IpProtocol: tcp, FromPort: 22, ToPort: 22, "


@pytest.mark.parametrize(
    ("template", "status"),
    [
        (CFN, "PASS"),
        (CFN + RULE + "CidrIp: 0.0.0.0/0}\n", "BLOCK"),
        (CFN + '        - {IpProtocol: "-1", CidrIp: 0.0.0.0/0}\n', "BLOCK"),
        (CFN + RULE + "SourcePrefixListId: pl-0abc}\n", "UNKNOWN"),
        ("Transform: MyMacro\n" + CFN, "UNKNOWN"),
        (CFN.replace("  Web:", "  Renamed:"), "UNKNOWN"),
        (
            CFN + "      SecurityGroupIngress:\n" + RULE + "CidrIp: 0.0.0.0/0}\n",
            "UNKNOWN",
        ),
    ],
    ids=["good", "open", "all-protocols", "prefix-list", "macro", "renamed", "duplicate-key"],
)
def test_cfn_template_tricks(tmp_path: Path, template: str, status: str) -> None:
    repo = _repo(tmp_path, {"net.yaml": template}, CFN_NETWORK)
    for files in (None, [repo / "net.yaml"]):
        res = check_source(repo, CFN_CONFIG, files)
        assert res.status == status, res.to_dict()


def test_cfn_alias_bomb_is_refused_quickly(tmp_path: Path) -> None:
    levels = "".join(f"  l{i}: &l{i} [{', '.join([f'*l{i - 1}'] * 10)}]\n" for i in range(1, 12))
    repo = _repo(tmp_path, {"net.yaml": f"Metadata:\n  l0: &l0 [x]\n{levels}{CFN}"}, CFN_NETWORK)
    assert check_source(repo, CFN_CONFIG).status == "UNKNOWN"


def test_many_comments_before_a_header_do_not_hang() -> None:
    # In memory: some antivirus tools take a minute to scan a file like this.
    text = "/**/ " * 5000 + "x\n" + "resource " + "/* a */ " * 5000 + "\n"
    start = time.monotonic()
    assert _RULE_HEADER.search(text) is None
    inst = Instance((), Path())
    inst.texts = [(Path("x.tf"), text)]
    assert list(inst.headers("resource", "aws_s3_bucket_policy", r"[\w-]+")) == []
    assert time.monotonic() - start < 5
