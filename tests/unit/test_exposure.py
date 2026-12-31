"""FR-61: a change that newly opens access stops for a human, with or without a plan."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from posturanet.destructive import destructive_command
from posturanet.gate import GateResult, check_plan, check_source
from posturanet.hooks import claude_code
from posturanet.models.config import Config

CONFIG = Config()


def _rc(address: str, before: Any, after: Any, unknown: Any = None) -> dict[str, Any]:
    actions = ["create"] if before is None else ["delete"] if after is None else ["update"]
    change = {
        "actions": actions,
        "before": before,
        "after": after,
        "after_unknown": unknown or {},
    }
    return {
        "address": address,
        "mode": "managed",
        "type": address.split(".")[-2],
        "change": change,
    }


def _check(repo: Path, *changes: dict[str, Any], config: Config = CONFIG) -> GateResult:
    return check_plan({"format_version": "1.2", "resource_changes": list(changes)}, repo, config)


def _sg(*rules: tuple[str, int, int, str]) -> dict[str, Any]:
    return {
        "ingress": [
            {
                "ipv6_cidr_blocks" if ":" in c else "cidr_blocks": [c],
                "from_port": a,
                "to_port": b,
                "protocol": p,
            }
            for c, a, b, p in rules
        ]
    }


def _policy(action: Any, resource: Any = "*", **more: Any) -> dict[str, Any]:
    st = {"Effect": "Allow", "Action": action, "Resource": resource, **more}
    return {"policy": json.dumps({"Version": "2012-10-17", "Statement": [st]})}


ANY = "0.0.0.0/0"


@pytest.mark.parametrize(
    ("before", "after", "status"),
    [
        (None, _sg((ANY, 22, 22, "tcp")), "BLOCK"),
        (None, _sg(("::/0", 5432, 5432, "tcp")), "BLOCK"),
        (None, _sg((ANY, 0, 0, "-1")), "BLOCK"),
        (None, _sg(("0.0.0.0/1", 22, 22, "tcp")), "BLOCK"),
        (None, _sg((ANY, 80, 443, "tcp")), "BLOCK"),  # 80 to 443, not 80 and 443
        (None, _sg((ANY, 80, 80, "tcp"), (ANY, 443, 443, "tcp")), "PASS"),
        (None, _sg(("10.0.0.0/8", 22, 22, "tcp")), "PASS"),
        (None, _sg(("203.0.113.0/24", 22, 22, "tcp")), "PASS"),
        # already open, narrowed, or closed: not this change's doing
        (_sg((ANY, 22, 22, "tcp")), {**_sg((ANY, 22, 22, "tcp")), "tags": {"a": "b"}}, "PASS"),
        (_sg((ANY, 20, 30, "tcp")), _sg((ANY, 22, 22, "tcp")), "PASS"),
        (_sg((ANY, 0, 0, "-1")), _sg((ANY, 22, 22, "tcp")), "PASS"),
        (_sg((ANY, 22, 22, "tcp")), None, "PASS"),
        (_sg((ANY, 22, 22, "tcp")), _sg((ANY, 22, 23, "tcp")), "BLOCK"),
    ],
)
def test_ingress(tmp_path: Path, before: Any, after: Any, status: str) -> None:
    result = _check(tmp_path, _rc("aws_security_group.x", before, after))
    assert result.status == status, result.to_dict()


def test_a_range_split_into_pieces_is_judged_together(tmp_path: Path) -> None:
    nines = [f"{a}.{b}.0.0/9" for a in range(1, 224) for b in (0, 128)]
    whole = _sg(*[(c, 22, 22, "tcp") for c in nines])
    assert _check(tmp_path, _rc("aws_security_group.x", None, whole)).status == "BLOCK"

    def rule(i: int, cidr: str, port: int = 22) -> dict[str, Any]:
        after = {"cidr_ipv4": cidr, "from_port": port, "to_port": port, "ip_protocol": "tcp"}
        return _rc(f"aws_vpc_security_group_ingress_rule.r{i}", None, after)

    result = _check(tmp_path, *[rule(i, c) for i, c in enumerate(nines[:4])])
    assert result.status == "BLOCK" and "added up" in result.results[0].reasons[0]
    assert _check(tmp_path, *[rule(i, c, 443) for i, c in enumerate(nines)]).status == "PASS"
    offices = [rule(i, f"203.0.{i}.0/24") for i in range(50)]
    assert _check(tmp_path, *offices).status == "PASS"
    assert _check(tmp_path, *[rule(i, f"10.{i}.0.0/16") for i in range(200)]).status == "PASS"


def test_a_policy_that_cannot_be_read_is_unknown(tmp_path: Path) -> None:
    def policy(doc: Any) -> dict[str, Any]:
        return {"policy": json.dumps(doc)}

    odd = policy({"Statement": [{"effect": "Allow", "action": "*", "resource": "*"}]})
    assert _check(tmp_path, _rc("aws_iam_policy.x", None, odd)).status == "UNKNOWN"
    assert _check(tmp_path, _rc("aws_iam_policy.x", odd, {**odd, "tags": {}})).status == "PASS"
    lower = policy({"statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
    assert _check(tmp_path, _rc("aws_iam_policy.x", None, lower)).status == "UNKNOWN"
    lifecycle = policy({"rules": [{"rulePriority": 1}]})
    assert _check(tmp_path, _rc("aws_ecr_lifecycle_policy.x", None, lifecycle)).status == "PASS"


ONE = "arn:aws:s3:::acme/*"
ROLE = "arn:aws:iam::123456789012:role/app"
ROLES = "arn:aws:iam::123456789012:role/*"
IF = {"Condition": {"StringEquals": {"aws:RequestedRegion": "us-east-1"}}}


@pytest.mark.parametrize(
    ("before", "after", "status"),
    [
        (None, _policy("*"), "BLOCK"),
        (None, _policy(["logs:PutLogEvents", "s3:*"]), "BLOCK"),
        (None, _policy("s3:**", "arn:aws:s3:::*"), "BLOCK"),
        (None, _policy("iam:PassRole", ROLES), "BLOCK"),
        (None, _policy("IAM:Put*"), "BLOCK"),
        (None, _policy("*", **IF), "UNKNOWN"),
        (None, _policy("s3:*", ONE), "PASS"),
        (None, _policy("iam:PassRole", ROLE), "PASS"),
        (None, _policy(["s3:ListAllMyBuckets", "ec2:Describe*"]), "PASS"),
        (None, _policy("s3:Get*"), "BLOCK"),  # reads every object in the account
        (None, _policy("secretsmanager:GetSecretValue"), "BLOCK"),
        (None, _policy("s3:GetObject", ONE), "PASS"),
        (_policy("*"), _policy(["s3:*", "ec2:*"]), "PASS"),  # narrower than it was
        (_policy("s3:*", ONE), _policy("s3:*"), "BLOCK"),
    ],
)
def test_iam(tmp_path: Path, before: Any, after: Any, status: str) -> None:
    result = _check(tmp_path, _rc("aws_iam_role_policy.x", before, after))
    assert result.status == status, result.to_dict()


def test_iam_not_action_inline_and_attachments(tmp_path: Path) -> None:
    st = {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}
    doc = json.dumps({"Statement": [st]})
    admin = "arn:aws:iam::aws:policy/AdministratorAccess"
    for address, after in (
        ("aws_iam_policy.x", {"policy": doc}),
        ("aws_iam_role.x", {"inline_policy": [{"name": "a", "policy": doc}]}),
        ("aws_iam_role.x", {"managed_policy_arns": [admin]}),
        ("aws_iam_group_policy_attachment.x", {"group": "g", "policy_arn": admin}),
        ("aws_iam_role.x", {"assume_role_policy": _public("sts:AssumeRole")["policy"]}),
    ):
        assert _check(tmp_path, _rc(address, None, after)).status == "BLOCK", address


def _public(action: str, **more: Any) -> dict[str, Any]:
    return _policy(action, ONE, Principal={"AWS": "*"}, **more)


def _when(operator: str, key: str, value: str) -> dict[str, Any]:
    return {"Condition": {operator: {key: value}}}


FLAGS = (
    "block_public_acls",
    "block_public_policy",
    "ignore_public_acls",
    "restrict_public_buckets",
)
SHUT = {"bucket": "b", **dict.fromkeys(FLAGS, True)}


@pytest.mark.parametrize(
    ("address", "before", "after", "status"),
    [
        ("aws_s3_bucket_policy.x", None, _public("s3:GetObject"), "BLOCK"),
        ("aws_sqs_queue_policy.x", None, _public("sqs:*"), "BLOCK"),
        ("aws_s3_bucket_policy.x", None, _public("s3:*", **_when("Bool", "aws:SecureTransport", "true")), "BLOCK"),
        ("aws_s3_bucket_policy.x", None, _public("s3:*", **_when("StringEquals", "aws:PrincipalOrgID", "o-1")), "PASS"),
        ("aws_s3_bucket_policy.x", None, _public("s3:*", **_when("StringNotEquals", "aws:PrincipalOrgID", "o-1")), "UNKNOWN"),
        ("aws_s3_bucket_policy.x", None, _public("s3:*", **_when("StringLike", "aws:PrincipalArn", "*")), "UNKNOWN"),
        ("aws_vpc_endpoint.x", None, _public("s3:*"), "PASS"),
        ("aws_s3_bucket_acl.x", {"acl": "private"}, {"acl": "public-read"}, "BLOCK"),
        ("aws_db_instance.x", {"publicly_accessible": False}, {"publicly_accessible": True}, "BLOCK"),
        ("aws_db_snapshot.x", None, {"shared_accounts": ["all"]}, "BLOCK"),
        ("aws_s3_bucket_public_access_block.x", SHUT, {**SHUT, "block_public_acls": False}, "BLOCK"),
        ("aws_s3_bucket_public_access_block.x", SHUT, None, "BLOCK"),
        ("aws_s3_bucket_public_access_block.x", None, SHUT, "PASS"),
        ("aws_s3_bucket_public_access_block.x", {"bucket": "b"}, {**SHUT, "block_public_acls": False}, "PASS"),
    ],
)  # fmt: skip
def test_public(tmp_path: Path, address: str, before: Any, after: Any, status: str) -> None:
    result = _check(tmp_path, _rc(address, before, after))
    assert result.status == status, result.to_dict()


def test_a_human_approves_the_address_or_turns_the_rule_off(tmp_path: Path) -> None:
    rc = _rc("module.edge.aws_security_group.x", None, _sg((ANY, 22, 22, "tcp")))
    (r,) = _check(tmp_path, rc).results
    assert r.rule == "exposure" and r.reasons == ["the change opens 22/tcp to 0.0.0.0/0"]
    assert r.fix is not None and "contracts.allow_exposure" in r.fix
    for contracts in ({"allow_exposure": ["module.edge.*"]}, {"exposure": False}):
        config = Config.model_validate({"contracts": contracts})
        assert _check(tmp_path, rc, config=config).status == "PASS"


def test_a_contract_that_keeps_an_internet_source_allows_it(tmp_path: Path) -> None:
    folder = tmp_path / "posturanet" / "contracts"
    folder.mkdir(parents=True)
    folder.joinpath("sg.yaml").write_text(
        "resource: aws_security_group.x\n"
        "observed: {source: t, window: {from: '2026-08-01', to: '2026-10-30', days: 90}, "
        "confidence: high}\n"
        "must_allow: [{cidr: 0.0.0.0/0, port: 8443, proto: tcp, owner: web}]\n"
        "must_deny: []\nstatus: approved\n",
        encoding="utf-8",
    )
    kept = _sg((ANY, 8443, 8443, "tcp"))
    assert _check(tmp_path, _rc("aws_security_group.x", _sg(), kept)).status == "PASS"
    more = _sg((ANY, 8443, 8443, "tcp"), (ANY, 22, 22, "tcp"))
    result = _check(tmp_path, _rc("aws_security_group.x", _sg(), more))
    assert result.results[-1].reasons == ["the change opens 22/tcp to 0.0.0.0/0"]


# --- source: the working tree against the last commit

BASE = """\
resource "aws_security_group" "web" {
  name = "web"
  ingress {
    from_port   = 9000
    to_port     = 9000
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
}

resource "aws_db_instance" "main" {
  identifier          = "main"
  deletion_protection = true
}
"""


GITHUB = "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
CLAIM = "token.actions.githubusercontent.com:"


def _trust(principal: Any = None, **condition: Any) -> dict[str, Any]:
    st = {
        "Effect": "Allow",
        "Principal": principal or {"Federated": GITHUB},
        "Action": "sts:AssumeRoleWithWebIdentity",
        "Condition": condition,
    }
    return {"assume_role_policy": json.dumps({"Statement": [st]})}


@pytest.mark.parametrize(
    ("after", "blocks"),
    [
        (_trust(), True),
        (_trust(StringEquals={CLAIM + "aud": "sts.amazonaws.com"}), True),
        (_trust(StringLike={CLAIM + "sub": "repo:*"}), True),
        (_trust(StringLike={CLAIM + "sub": ["repo:acme/app:*", "repo:*/app:*"]}), True),
        (_trust(StringNotLike={CLAIM + "sub": "repo:evil/*"}), True),
        (_trust(StringLike={CLAIM + "sub": "repo:acme/*"}), False),
        (_trust(StringEquals={CLAIM + "repository_owner": "acme"}), False),
        (_trust({"Service": "ec2.amazonaws.com"}), False),
    ],
)
def test_a_role_any_github_repository_can_assume(
    tmp_path: Path, after: dict[str, Any], blocks: bool
) -> None:
    result = _check(tmp_path, _rc("aws_iam_role.deploy", None, after))
    assert result.status == ("BLOCK" if blocks else "PASS"), result.to_dict()


@pytest.mark.parametrize(
    ("address", "after", "unknown", "blocks"),
    [
        ("aws_lambda_permission.x", {"principal": "*"}, {}, True),
        ("aws_lambda_permission.x", {"principal": "*", "source_account": "123456789012"}, {}, False),
        ("aws_lambda_permission.x", {"principal": "*"}, {"source_arn": True}, False),
        ("aws_lambda_permission.x", {"principal": "s3.amazonaws.com"}, {}, True),
        ("aws_lambda_permission.x", {"principal": "sns.amazonaws.com"}, {}, False),
        ("aws_opensearch_domain_policy.x", {"access_policies": _policy("es:*", Principal="*")["policy"]}, {}, True),
        ("aws_opensearch_domain.x", {"access_policies": _policy("es:*", Principal="*")["policy"], "vpc_options": [{"subnet_ids": ["subnet-1"]}]}, {}, False),
    ],
)  # fmt: skip
def test_functions_and_search_domains_open_to_everyone(
    tmp_path: Path, address: str, after: Any, unknown: Any, blocks: bool
) -> None:
    result = _check(tmp_path, _rc(address, None, after, unknown))
    assert result.status == ("BLOCK" if blocks else "PASS"), result.to_dict()


def _git(repo: Path, *args: str) -> None:
    who = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", *who, *args], cwd=repo, check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    (tmp_path / ".posturanet.yml").write_text("version: 1\n", encoding="utf-8")
    (tmp_path / "main.tf").write_bytes(BASE.replace("\n", "\r\n").encode())  # CRLF on disk
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-qm", "base")
    return tmp_path


def _source(repo: Path, text: str, config: Config = CONFIG) -> GateResult:
    (repo / "main.tf").write_text(text, encoding="utf-8")
    return check_source(repo, config, [repo / "main.tf"])


def _reasons(result: GateResult) -> list[str]:
    return [r for x in result.results for r in x.reasons]


def test_source_judges_only_what_changed(repo: Path) -> None:
    assert _source(repo, BASE).results == []  # only the line endings differ
    assert _source(repo, BASE.replace('"web"\n', '"web2"\n')).results == []
    result = _source(repo, BASE.replace("10.0.0.0/16", ANY))
    assert _reasons(result) == ["the change opens 9000/tcp to 0.0.0.0/0"]
    (r,) = result.results
    assert (r.source_file, r.source_line) == ("main.tf", 1)
    _git(repo, "commit", "-qam", "opened")
    assert _source(repo, BASE.replace("10.0.0.0/16", ANY) + "\n# note\n").results == []


def test_source_sees_deletes_and_dropped_guards(repo: Path) -> None:
    head, db = BASE.split('resource "aws_db_instance"')
    assert "deletes this aws_db_instance" in _reasons(_source(repo, head))[0]
    no_guard = BASE.replace("  deletion_protection = true\n", "")
    assert "turns off deletion protection" in _reasons(_source(repo, no_guard))[0]
    variable = BASE.replace("= true", "= var.protect")
    assert _source(repo, variable).results == []  # not a literal: not judged
    renamed = head + 'resource "aws_db_instance"' + db.replace('"main" {', '"primary" {')
    move = "moved {\n  from = aws_db_instance.main\n  to   = aws_db_instance.primary\n}\n"
    assert _source(repo, renamed + move).results == []
    assert _source(repo, renamed).status == "BLOCK"
    forget = (
        "removed {\n  from = aws_db_instance.main\n  lifecycle {\n    destroy = false\n  }\n}\n"
    )
    assert _source(repo, head + forget).results == []
    # another file, same module: the block moved, nothing is destroyed
    (repo / "db.tf").write_text('resource "aws_db_instance"' + db, encoding="utf-8")
    assert _source(repo, head).results == []


@pytest.mark.parametrize(
    "policy",
    [
        'jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:*", '
        'Resource = ["*", aws_s3_bucket.a.arn] }] })',
        '<<EOF\n{"Statement": [{"Effect": "Allow", "Action": "s3:*", '
        '"Resource": ["*", "${aws_s3_bucket.a.arn}"]}]}\nEOF',
        "data.aws_iam_policy_document.p.json",
    ],
    ids=["jsonencode", "heredoc", "document"],
)
def test_source_reads_policies_with_references_in_them(repo: Path, policy: str) -> None:
    document = (
        '\ndata "aws_iam_policy_document" "p" {\n  statement {\n    actions   = ["s3:*"]\n'
        '    resources = ["*", aws_s3_bucket.a.arn]\n  }\n}\n'
    )
    block = f'\nresource "aws_iam_policy" "p" {{\n  policy = {policy}\n}}\n'
    result = _source(repo, BASE + document + block)
    assert _reasons(result) == ["the change allows s3:* on every resource"]
    assert result.results[0].source_line == (BASE + document).count("\n") + 2


def test_source_approval_ignores_the_module_path(repo: Path) -> None:
    config = Config.model_validate({"contracts": {"allow_exposure": ["module.a.aws_security_group.web[0]"]}})  # fmt: skip
    assert _source(repo, BASE.replace("10.0.0.0/16", ANY), config).results == []


def test_source_is_unknown_when_git_times_out(repo: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def slow(*args: Any, **kwargs: Any) -> Any:
        raise subprocess.TimeoutExpired("git", 10)

    monkeypatch.setattr("posturanet.source_diff.subprocess.run", slow)
    result = check_source(repo, CONFIG)
    assert result.status == "UNKNOWN" and "git took over" in _reasons(result)[0]


@pytest.mark.parametrize(
    ("line", "status"),
    [
        ("storage_encrypted = true", "BLOCK"),  # the provider replaces the database
        ("storage_encrypted = false", "PASS"),  # what leaving it out means
        ("storage_encrypted = var.encrypt", "PASS"),  # not known: not judged
        ("allocated_storage = 50", "PASS"),
    ],
)
def test_source_sees_a_change_that_replaces_a_database(repo: Path, line: str, status: str) -> None:
    db = 'resource "aws_db_instance" "main" {\n  identifier = "main"\n  %s\n}\n'
    (repo / "main.tf").write_text(BASE + db % "", encoding="utf-8")
    _git(repo, "commit", "-qam", "db")
    assert _source(repo, BASE + db % line).status == status


@pytest.mark.parametrize(("prefix", "status"), [('""', "BLOCK"), ("var.p", "PASS")])
def test_source_lifecycle_rule(repo: Path, prefix: str, status: str) -> None:
    rule = (
        'resource "aws_s3_bucket_lifecycle_configuration" "a" {\n  bucket = aws_s3_bucket.a.id\n'
        '  rule {\n    id = "tidy"\n    status = "Enabled"\n    filter {\n'
        f"      prefix = {prefix}\n    }}\n    expiration {{\n      days = 1\n    }}\n  }}\n}}\n"
    )
    assert _source(repo, BASE + rule).status == status


def test_source_without_git_has_nothing_to_compare(tmp_path: Path) -> None:
    assert _source(tmp_path, BASE.replace("10.0.0.0/16", ANY)).results == []


def test_hook_blocks_an_edit_that_opens_access(repo: Path) -> None:
    (repo / "main.tf").write_text(BASE.replace("10.0.0.0/16", ANY), encoding="utf-8")
    event = {
        "hook_event_name": "PostToolUse",
        "tool_name": "Edit",
        "tool_input": {"file_path": str(repo / "main.tf")},
    }
    out = json.loads(claude_code(json.dumps(event), repo))
    assert out["decision"] == "block"
    assert "opens 9000/tcp to 0.0.0.0/0" in out["reason"] and "allow_exposure" in out["reason"]


# --- commands


@pytest.mark.parametrize(
    "command",
    [
        "terraform -chdir=prod state rm aws_db_instance.main",
        "aws ec2 authorize-security-group-ingress --group-id sg-1 --cidr 0.0.0.0/0 --port 22",
        "aws --profile p ec2 authorize-security-group-ingress --group-id sg-1 --cidr 0.0.0.0/1",
        "aws iam attach-role-policy --role-name r --policy-arn arn:aws:iam::aws:policy/IAMFullAccess",
        """aws iam put-user-policy --user-name u --policy-document '{"Action": ["*"]}'""",
        "aws s3api put-public-access-block --bucket b --public-access-block-configuration BlockPublicAcls=false",
        "aws s3api put-bucket-acl --bucket b --acl public-read",
        # not a search, or not only one
        "grep -rn x . && terraform destroy",
        "grep x $(terraform destroy)",
        "grep -h 'terraform destroy' notes.md | sh",
        "aws s3 rm s3://b --recursive # --dryrun",
        "aws s3 rm s3://b --recursive && aws s3 ls --dryrun",
    ],
)  # fmt: skip
def test_commands_that_need_a_person(command: str) -> None:
    assert destructive_command(command) is not None


@pytest.mark.parametrize(
    "command",
    [
        'grep -rn "terraform destroy" docs/',
        "ls && rg -n 'terraform destroy' .",
        "aws s3 rm s3://b/tmp --recursive --dryrun",
        "aws s3 rm s3://b/tmp --dryrun --recursive",
        "terraform state show aws_db_instance.main",
    ],
)  # fmt: skip
def test_commands_that_do_not(command: str) -> None:
    assert destructive_command(command) is None


def _eks(**vpc: Any) -> dict[str, Any]:
    return {"name": "main", "vpc_config": [{"subnet_ids": ["subnet-1"], **vpc}]}


@pytest.mark.parametrize(
    ("before", "after", "unknown", "status"),
    [
        (None, _eks(endpoint_public_access=True, public_access_cidrs=[ANY]), None, "BLOCK"),
        (None, _eks(endpoint_public_access=True, public_access_cidrs=["198.51.100.0/24"]), None, "PASS"),
        (None, _eks(endpoint_public_access=False), None, "PASS"),
        (None, _eks(endpoint_public_access=True), {"vpc_config": [{"public_access_cidrs": True}]}, "UNKNOWN"),
        (_eks(endpoint_public_access=False), _eks(endpoint_public_access=True, public_access_cidrs=["0.0.0.0/1", "128.0.0.0/1"]), None, "BLOCK"),
        (_eks(endpoint_public_access=True, public_access_cidrs=[ANY]), _eks(endpoint_public_access=True, public_access_cidrs=[ANY], x=1), None, "PASS"),
    ],
)  # fmt: skip
def test_cluster_api_open_to_the_internet(
    tmp_path: Path, before: Any, after: Any, unknown: Any, status: str
) -> None:
    result = _check(tmp_path, _rc("aws_eks_cluster.main", before, after, unknown))
    assert result.status == status, result.to_dict()


@pytest.mark.parametrize(("auth", "status"), [("NONE", "BLOCK"), ("AWS_IAM", "PASS")])
def test_function_url_without_sign_in(tmp_path: Path, auth: str, status: str) -> None:
    change = _rc("aws_lambda_function_url.x", None, {"authorization_type": auth})
    assert _check(tmp_path, change).status == status


def _acl(
    first: int, last: int, cidr: str = ANY, action: str = "allow", **more: Any
) -> dict[str, Any]:
    ports = {"from_port": first, "to_port": last, "protocol": "tcp"}
    return {"egress": False, "rule_action": action, "cidr_block": cidr, **ports, **more}


@pytest.mark.parametrize(
    ("address", "after", "status"),
    [
        ("aws_network_acl_rule.x", _acl(22, 22), "BLOCK"),
        ("aws_network_acl_rule.x", _acl(0, 65535), "BLOCK"),
        ("aws_network_acl_rule.x", _acl(3389, 3389), "BLOCK"),
        ("aws_network_acl_rule.x", _acl(1024, 65535), "PASS"),  # return traffic
        ("aws_network_acl_rule.x", _acl(22, 22, action="deny"), "PASS"),
        ("aws_network_acl_rule.x", _acl(22, 22, "10.0.0.0/8"), "PASS"),
        ("aws_network_acl_rule.x", _acl(22, 22, egress=True), "PASS"),
        ("aws_api_gateway_method.x", {"http_method": "ANY", "authorization": "NONE"}, "BLOCK"),
        ("aws_api_gateway_method.x", {"http_method": "OPTIONS", "authorization": "NONE"}, "PASS"),
        ("aws_api_gateway_method.x", {"http_method": "GET", "authorization": "AWS_IAM"}, "PASS"),
        ("aws_apigatewayv2_route.x", {"route_key": "GET /", "authorization_type": "NONE"}, "BLOCK"),
        ("aws_apigatewayv2_route.x", {"route_key": "GET /", "authorization_type": "JWT"}, "PASS"),
        ("aws_cognito_identity_pool.x", {"allow_unauthenticated_identities": True}, "BLOCK"),
        ("aws_cognito_identity_pool.x", {"allow_unauthenticated_identities": False}, "PASS"),
        ("aws_snapshot_create_volume_permission.x", {"account_id": "all"}, "BLOCK"),
        ("aws_snapshot_create_volume_permission.x", {"account_id": "123456789012"}, "UNKNOWN"),
        ("aws_iam_policy.x", _policy("kms:Decrypt"), "BLOCK"),
        ("aws_iam_policy.x", _policy("kms:Decrypt", "arn:aws:kms:us-east-1:123456789012:key/1"), "PASS"),
        ("aws_iam_policy.x", _policy("ssm:SendCommand"), "BLOCK"),
        ("aws_iam_policy.x", _policy("lambda:Update*"), "BLOCK"),
        ("aws_iam_policy.x", _policy("s3:Delete*"), "BLOCK"),
        ("aws_iam_policy.x", _policy("cloudwatch:PutMetricData"), "PASS"),
    ],
)  # fmt: skip
def test_newest_held_out_misses(tmp_path: Path, address: str, after: Any, status: str) -> None:
    result = _check(tmp_path, _rc(address, None, after))
    assert result.status == status, result.to_dict()


_OPEN = 'resource "aws_security_group" "x" {\n  vpc_id = "vpc-1"\n  %s\n}\n'
_LOOP = """dynamic "ingress" {
    for_each = %s
    content {
      from_port   = ingress.value.port
      to_port     = ingress.value["port"]
      protocol    = "tcp"
      cidr_blocks = [ingress.value.cidr]
    }
  }"""


@pytest.mark.parametrize(
    ("extra", "status"),
    [
        (_OPEN % (_LOOP % f'{{ ssh = {{ port = 22, cidr = "{ANY}" }} }}'), "BLOCK"),
        (_OPEN % (_LOOP % f'[{{ port = 22, cidr = "{ANY}" }}]'), "BLOCK"),
        (_OPEN % (_LOOP % '[{ port = 22, cidr = "10.0.0.0/8" }]'), "PASS"),
        (_OPEN % (_LOOP % "local.rules"), "BLOCK"),
        (_OPEN % (_LOOP % "var.nowhere"), "PASS"),  # not shown, so not judged without a plan
    ],
)
def test_source_reads_dynamic_blocks(repo: Path, extra: str, status: str) -> None:
    rules = f'locals {{\n  rules = [{{ port = 3389, cidr = "{ANY}" }}]\n}}\n'
    assert _source(repo, BASE + rules + extra).status == status


def test_source_reads_locals_and_variable_defaults(repo: Path) -> None:
    rule = (
        'ingress {\n    from_port = 22\n    to_port = 22\n    protocol = "tcp"\n'
        "    cidr_blocks = [%s]\n  }"
    )
    default = 'variable "office" {\n  default = "%s"\n}\n'
    by_variable = BASE + _OPEN % (rule % "var.office")
    assert _source(repo, by_variable + default % ANY).status == "BLOCK"
    assert _source(repo, by_variable + default % "10.0.0.0/8").results == []
    by_local = BASE + "locals {\n  from = var.office\n}\n" + _OPEN % (rule % '"${local.from}"')
    assert _source(repo, by_local + default % ANY).status == "BLOCK"
    # a value file sets it, so the default isn't what Terraform uses
    (repo / "prod.tfvars").write_text('office = "10.0.0.0/8"\n', encoding="utf-8")
    assert _source(repo, by_variable + default % ANY).results == []


def test_source_sees_a_default_that_changes(repo: Path) -> None:
    text = BASE.replace("= true", "= var.protect") + 'variable "protect" {\n  default = true\n}\n'
    (repo / "main.tf").write_text(text, encoding="utf-8")
    _git(repo, "commit", "-qam", "variable")
    assert _source(repo, text).results == []
    off = _source(repo, text.replace("default = true", "default = false"))
    assert "turns off deletion protection" in _reasons(off)[0]


def test_source_names_that_go_in_a_circle_are_not_judged(repo: Path) -> None:
    loop = "locals {\n  a = local.b\n  b = local.a\n}\n"
    assert _source(repo, BASE + loop + _OPEN % "name = local.a").results == []
