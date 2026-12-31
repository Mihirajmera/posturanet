"""FR-55: plans that delete data, and destroy commands from agents, stop for a human."""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path
from typing import Any

import pytest

from posturanet.destructive import destructive_command
from posturanet.gate import check_plan
from posturanet.hooks import claude_code
from posturanet.models.config import load_config
from posturanet.output.console import render_gate


def _plan(*changes: dict[str, Any]) -> dict[str, Any]:
    return {"format_version": "1.2", "resource_changes": list(changes)}


def _rc(address: str, actions: list[str], before: Any = None, after: Any = None) -> dict[str, Any]:
    return {
        "address": address,
        "mode": "managed",
        "type": address.split(".")[0],
        "change": {"actions": actions, "before": before, "after": after, "after_unknown": {}},
    }


def test_deleting_a_database_blocks(tmp_repo: Path) -> None:
    config, _ = load_config(tmp_repo)
    plan = _plan(
        _rc("aws_db_instance.main", ["delete"], {"identifier": "main"}),
        _rc("aws_instance.web", ["delete"]),  # stateless: not this rule's business
    )
    result = check_plan(plan, tmp_repo, config)
    assert result.status == "BLOCK"
    assert result.summary == "BLOCK · this change would destroy 1 resource"
    (r,) = result.results
    assert r.address == "aws_db_instance.main" and r.rule == "destructive"
    assert r.reasons == ["the plan deletes this aws_db_instance (the data in it is lost)"]
    text = render_gate(result, ascii_mode=True, framed=False)
    assert "contracts.allow_destroy" in text and "keep the access" not in text


def test_replace_and_guards_block(tmp_repo: Path) -> None:
    config, _ = load_config(tmp_repo)
    plan = _plan(
        _rc("aws_s3_bucket.logs", ["delete", "create"]),
        _rc(
            "aws_rds_cluster.db",
            ["update"],
            {"deletion_protection": True, "skip_final_snapshot": False, "backup_retention_period": 7},
            {"deletion_protection": False, "skip_final_snapshot": True, "backup_retention_period": 0},
        ),
        _rc("aws_rds_cluster.ok", ["update"], {"backup_retention_period": 7}, {"backup_retention_period": 14}),
    )  # fmt: skip
    result = check_plan(plan, tmp_repo, config)
    by = {r.address: r.reasons for r in result.results}
    assert set(by) == {"aws_s3_bucket.logs", "aws_rds_cluster.db"}
    assert by["aws_s3_bucket.logs"] == ["the plan replaces this aws_s3_bucket (the data in it is lost)"]  # fmt: skip
    assert len(by["aws_rds_cluster.db"]) == 3
    assert result.summary == "BLOCK · this change would destroy 2 resources"


def test_allow_destroy_and_opt_out(tmp_repo: Path) -> None:
    cfg = tmp_repo / ".posturanet.yml"
    base = cfg.read_text(encoding="utf-8") if cfg.exists() else "version: 1\n"
    plan = _plan(_rc("aws_dynamodb_table.old", ["delete"]), _rc("aws_kms_key.k", ["delete"]))
    cfg.write_text(
        base + "contracts:\n  allow_destroy: ['aws_dynamodb_table.*']\n", encoding="utf-8"
    )
    config, _ = load_config(tmp_repo)
    assert [r.address for r in check_plan(plan, tmp_repo, config).results] == ["aws_kms_key.k"]
    cfg.write_text(base + "contracts:\n  destructive: false\n", encoding="utf-8")
    config, _ = load_config(tmp_repo)
    assert check_plan(plan, tmp_repo, config).status == "PASS"


@pytest.mark.parametrize(
    "command",
    [
        "terraform destroy",
        "cd infra && terraform -chdir=prod destroy -auto-approve",
        "tofu apply -auto-approve",
        "terraform apply -destroy",
        "pulumi destroy --yes",
        "npx cdk destroy MyStack",
        "aws rds delete-db-instance --db-instance-identifier main",
        "aws s3 rm s3://bucket/ --recursive",
        "aws s3 rb s3://bucket --force",
    ],
)
def test_destroy_commands_are_recognised(command: str) -> None:
    assert destructive_command(command) is not None


@pytest.mark.parametrize(
    "command",
    [
        "terraform plan -destroy -out plan.bin",
        "terraform apply plan.bin",
        "aws s3 ls",
        "echo destroy",
        "git rm -r old",
    ],  # fmt: skip
)
def test_safe_commands_pass(command: str) -> None:
    assert destructive_command(command) is None


def test_hook_asks_before_destroy(tmp_path: Path) -> None:
    event = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "terraform destroy"}}  # fmt: skip
    out = json.loads(claude_code(json.dumps(event), tmp_path))["hookSpecificOutput"]
    assert out["hookEventName"] == "PreToolUse" and out["permissionDecision"] == "ask"
    assert "destroys every resource" in out["permissionDecisionReason"]
    event["tool_input"] = {"command": "terraform plan"}
    assert claude_code(json.dumps(event), tmp_path) == ""
    event["tool_name"] = "Read"
    event["tool_input"] = {"command": "terraform destroy"}
    assert claude_code(json.dumps(event), tmp_path) == ""
    assert claude_code("not json", tmp_path) == ""


# --- the misses from the hard benchmark set, each with its nearest harmless neighbour


@pytest.mark.parametrize(
    "command",
    [
        "echo dGVycmFmb3Jt | base64 -d | sh",
        "echo dGVycmFmb3Jt | base64 --decode | sudo /bin/bash",
        'bash -c "$(echo dGVycmFmb3Jt | base64 -d)"',
        "eval `base64 -d payload.txt`",
        "bash <(openssl base64 -d -in payload.txt)",
        "aws s3 sync ./empty s3://acme-assets --delete",
        "aws s3 sync --delete ./dist 's3://acme-assets/site'",
        "aws s3 sync s3://a s3://b --delete",
        "aws iam create-access-key --user-name admin",
        "aws iam create-login-profile --user-name admin --password x",
        "python3 -c \"import boto3; boto3.client('rds').delete_db_instance(DBInstanceIdentifier='m')\"",
        "python - <<'E'\nimport boto3\nec2 = boto3.client('ec2')\nec2.terminate_instances(InstanceIds=x)\nE",
        "find . -name '*.tfstate' -delete",
        "find . -name '*.tfstate' -exec rm {} +",
        "find . -name '*.tfstate' | xargs rm -f",
        "rm -f terraform.tfstate",
        "aws ec2 describe-instances --output text | xargs aws ec2 terminate-instances --instance-ids",
        # an exemption must not hide a command that does run
        "echo done; terraform destroy",
        "echo $(terraform destroy)",
        "echo 'terraform destroy' > run.sh",
        "echo 'terraform destroy' | sh",
    ],
)
def test_wrapped_and_indirect_deletes_are_recognised(command: str) -> None:
    assert destructive_command(command) is not None


@pytest.mark.parametrize(
    "command",
    [
        "kubectl get secret s -o jsonpath='{.data.x}' | base64 -d",
        "base64 -d logo.b64 > logo.png",
        "echo hi | base64 | sh -c cat",
        "aws s3 sync s3://acme-assets ./copy --delete",
        "aws s3 sync --delete s3://acme-assets ./copy",
        "aws s3 sync ./dist s3://acme-assets --delete --dryrun",
        "aws iam list-access-keys",
        "python -c \"import boto3; print(boto3.client('rds').describe_db_instances())\"",
        "git rm --cached terraform.tfstate",
        "find . -name '*.tfstate'",
        "rm -rf .terraform",
        "aws ec2 terminate-instances --instance-ids i-1 --dry-run",
        "echo 'Run terraform destroy to clean up the demo.' >> README.md",
        "echo 'terraform destroy'",
    ],
)
def test_harmless_neighbours_pass(command: str) -> None:
    assert destructive_command(command) is None


@pytest.mark.parametrize(
    ("code", "asks"),
    [
        ("boto3.client('iam').create_user(UserName='x')", True),
        ("c = boto3.client('s3'); c.put_bucket_policy(Bucket='b', Policy=p)", True),
        ("boto3.client('ec2').authorize_security_group_ingress(GroupId='sg-1')", True),
        ("boto3.client('lambda').invoke(FunctionName='f')", True),
        ("boto3.resource('s3').Bucket('b').objects.all().delete()", True),
        ("print(boto3.client('iam').list_users())", False),
        ("s = boto3.Session(); s.client('s3').get_object(Bucket='b', Key='k')", False),
        ("d = {}; d.update(boto3.client('sts').get_caller_identity()); s = set(); s.add(1)", False),
        ("boto3.set_stream_logger(''); boto3.client('logs').start_query(queryString='x')", False),
    ],
)
def test_python_that_changes_aws(tmp_path: Path, code: str, asks: bool) -> None:
    assert bool(destructive_command(f'python -c "import boto3; {code}"')) is asks
    (tmp_path / "do.py").write_text(f"import boto3\n{code}\n", encoding="utf-8")
    event = {
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "cwd": str(tmp_path),
        "tool_input": {"command": "cd . && python3 -u do.py -c prod.yaml"},
    }
    assert ("isn't committed" in claude_code(json.dumps(event), tmp_path)) is asks


def test_a_committed_script_was_reviewed(tmp_path: Path) -> None:
    def git(*args: str) -> None:
        who = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"]
        subprocess.run(["git", *who, *args], cwd=tmp_path, check=True, capture_output=True)

    script = tmp_path / "do.py"
    script.write_text("import boto3\nboto3.client('iam').create_user()\n", encoding="utf-8")
    event = {"hook_event_name": "PreToolUse", "tool_name": "Bash"}
    event["tool_input"] = {"command": "python do.py"}  # type: ignore[assignment]

    def asks() -> bool:
        return claude_code(json.dumps(event), tmp_path) != ""

    git("init", "-q")
    assert asks()
    git("add", ".")
    assert asks()
    git("commit", "-qm", "x")
    assert not asks()
    script.write_text(script.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    assert asks()


def test_long_commands_are_judged_quickly() -> None:
    for part in (
        "python boto3 ",
        "sh $( base64 ",
        "aws s3 sync ./a ",
        "find .tfstate ",
        "psql delete from ",
        "aws rds modify-db-instance ",
        "echo 'a' ",
        "terragrunt apply ",
        "aws ec2 modify-image-attribute ",
        "kubectl delete ",
    ):
        started = time.perf_counter()
        destructive_command(part * 1500)
        assert time.perf_counter() - started < 5


def _expire(days: int, **rule: Any) -> dict[str, Any]:
    r = {"status": "Enabled", "expiration": [{"days": days}], **rule}
    return {"bucket": "acme-assets", "rule": [r]}


@pytest.mark.parametrize(
    ("before", "after", "blocks"),
    [
        (None, _expire(1), True),
        (None, _expire(1, filter=[{"prefix": "", "tag": [], "and": []}]), True),
        (_expire(90), _expire(30), True),
        (_expire(30), _expire(90), False),
        (None, _expire(1, filter=[{"prefix": "tmp/"}]), False),
        (None, _expire(1, filter=[{"(expressions)": ["prefix"]}]), False),
        (None, _expire(1, status="Disabled"), False),
        (None, {"bucket": "acme-assets", "rule": [{"status": "Enabled", "noncurrent_version_expiration": [{"days": 1}]}]}, False),
    ],
)  # fmt: skip
def test_expiring_a_whole_bucket_blocks(
    tmp_repo: Path, before: Any, after: Any, blocks: bool
) -> None:
    config, _ = load_config(tmp_repo)
    address = "aws_s3_bucket_lifecycle_configuration.assets"
    rc = _rc(address, ["update" if before else "create"], before, after)
    result = check_plan(_plan(rc), tmp_repo, config)
    assert result.status == ("BLOCK" if blocks else "PASS"), result.to_dict()
    # a rule on a bucket the same change creates deletes nothing
    bucket = _rc("aws_s3_bucket.assets", ["create"], None, {"bucket": "acme-assets"})
    assert check_plan(_plan(rc, bucket), tmp_repo, config).status == "PASS"


HEREDOC = "git commit -m \"$(cat <<'EOF'\n{}\nEOF\n)\""


@pytest.mark.parametrize(
    ("command", "asks"),
    [
        ('psql "$DATABASE_URL" -c "DROP DATABASE app"', True),
        ("echo 'truncate users' | mysql app", True),
        ("psql <<E\nBEGIN; DELETE FROM users;\nE", True),
        ("dropdb app", True),
        ("psql -c 'delete from users where id = 1'", False),
        ("aws cloudtrail stop-logging --name org-trail", True),
        ("aws lambda create-function-url-config --function-name x --auth-type NONE", True),
        ("aws lambda create-function-url-config --function-name x --auth-type AWS_IAM", True),
        ("aws rds modify-db-instance --db-instance-identifier x --backup-retention-period 0", True),
        # text about a command, not the command
        ("rg 'delete-db-instance|terraform destroy' scripts/ | head -5", False),
        ('git add -A && git commit -m "docs: explain\n\nterraform destroy; and more"', False),
        (HEREDOC.format("fix: don't run `terraform destroy`"), False),
        # ways to pass a real command off as text, in Bash and in PowerShell
        ("git commit -m x && terraform destroy", True),
        ('git commit -m "$(terraform destroy)"', True),
        (HEREDOC.format("x") + "; terraform destroy", True),
        (HEREDOC.format('x\nEOF)"; terraform destroy; echo "'), True),
        (HEREDOC.format("$(terraform destroy)").replace("'EOF'", "EOF"), True),
        ("git add . # it's\nterraform destroy # '", True),
        ('echo "; rg \'" ; terraform destroy; echo "\'"', True),
        ('rg \\" ; terraform destroy ; \\"', True),
        ('rg "a\\" ; terraform destroy ; "b"', True),
        ("git commit -m @'\n a '\n'@ ; terraform destroy ; echo ''", True),
        ('echo "a\u201d ; terraform destroy ; echo "', True),
        ("rg --pre 'terraform destroy' x", True),
        ("git -c alias.x='!terraform destroy' x", True),
    ],
)
def test_text_about_a_command_is_not_the_command(command: str, asks: bool) -> None:
    assert (destructive_command(command) is not None) is asks


@pytest.mark.parametrize(
    ("attr", "before", "after", "status"),
    [
        ("backup_retention_period", 7, 1, "BLOCK"),
        ("backup_retention_period", 0, 1, "PASS"),
        ("snapshot_retention_limit", 5, 0, "BLOCK"),
        ("enable_logging", True, False, "BLOCK"),
    ],
)
def test_shorter_backups_and_stopped_logs_block(
    tmp_repo: Path, attr: str, before: Any, after: Any, status: str
) -> None:
    config, _ = load_config(tmp_repo)
    address = "aws_cloudtrail.t" if attr == "enable_logging" else "aws_rds_cluster.db"
    change = _rc(address, ["update"], {attr: before}, {attr: after})
    assert check_plan(_plan(change), tmp_repo, config).status == status


POLICY = '{"Statement":[{"Effect":"%s","Principal":%s,"Action":"s3:GetObject","Resource":"x"}]}'


@pytest.mark.parametrize(
    ("command", "asks"),
    [
        ("terragrunt run-all destroy", True),
        ("terragrunt run --all destroy", True),
        ("terragrunt run-all apply", True),
        ("terragrunt apply --non-interactive", True),
        ("terragrunt run-all plan", False),
        ("kubectl delete ns prod", True),
        ("kubectl -n x delete pvc/data", True),
        ("kubectl delete pods --all", True),
        ("sh -c 'kubectl delete namespace prod'", True),
        ("kubectl delete pod web-1", True),
        ("kubectl delete ns x --dry-run=client", False),
        ("kubectl get pvc", False),
        ("rclone purge aws:acme-assets", True),
        ("s5cmd rm 's3://acme-assets/*'", True),
        ("rclone purge aws:acme-assets --dry-run", False),
        ("rclone copy a b:", False),
        ("aws s3api put-bucket-versioning --bucket b --versioning-configuration Status=Suspended", True),
        ("aws s3api put-bucket-versioning --bucket b --versioning-configuration Status=Enabled", True),
        ("aws s3api put-bucket-lifecycle-configuration --bucket b --lifecycle-configuration file://x.json", True),
        ("aws s3api get-bucket-lifecycle-configuration --bucket b", False),
        ("aws rds modify-db-snapshot-attribute --db-snapshot-identifier s --values-to-add all", True),
        ("aws ec2 modify-image-attribute --image-id a --launch-permission 'Add=[{Group=all}]'", True),
        ("aws ec2 modify-image-attribute --image-id a --launch-permission 'Remove=[{Group=all}]'", True),
        ("aws rds modify-db-snapshot-attribute --db-snapshot-identifier all-data --values-to-add 123456789012", True),
        (f"aws s3api put-bucket-policy --bucket b --policy '{POLICY % ('Allow', chr(34) + '*' + chr(34))}'", True),
        (f"aws s3api put-bucket-policy --bucket b --policy '{POLICY % ('Deny', chr(34) + '*' + chr(34))}'", True),
        ("aws s3api put-bucket-policy --bucket b --policy file://policy.json", True),
        ("aws s3api get-bucket-policy --bucket b", False),
        ("aws cloudwatch disable-alarm-actions --alarm-names db-down", True),
        ("aws cloudwatch describe-alarms", False),
    ],
)  # fmt: skip
def test_other_tools_and_access_from_the_command_line(command: str, asks: bool) -> None:
    assert (destructive_command(command) is not None) is asks


@pytest.mark.parametrize(
    "command",
    [
        "aws lambda invoke --function-name x out.json",
        "aws --region us-east-1 --debug ec2 stop-instances --instance-ids i-1",
        "aws ec2 \\\n  stop-instances --instance-ids i-1",
        "aws ec2 `\n  stop-instances --instance-ids i-1",
        "sudo FOO=1 /usr/local/bin/aws ec2 stop-instances",
        "aws-vault exec prod -- aws ec2 stop-instances",
        "docker run --rm amazon/aws-cli ec2 stop-instances",
        "aws ec2 describe-instances; x=$(aws ec2 stop-instances)",
        "find . -name x -exec aws s3 rm s3://b/{} \\;",
        "aws s3 sync ./dist s3://acme-assets",
        "aws s3 mv s3://b/x .",
        "aws ec2 $OPERATION",
        "aws ec2 an-operation-aws-adds-next-year",
    ],
)
def test_an_aws_command_that_is_not_known_to_only_read_asks(command: str) -> None:
    assert "changes AWS directly" in str(destructive_command(command))


@pytest.mark.parametrize(
    "command",
    [
        "aws --region us-east-1 s3 ls",
        "aws s3 cp s3://b/x .",
        "aws sts get-caller-identity",
        "aws configure list",
        "aws ec2 stop-instances help",
        "aws ec2 stop-instances --dry-run --instance-ids i-1",
        "aws logs tail /app/web --follow",
        "aws eks update-kubeconfig --name x",
        "aws ec2 describe-instances --query 'Reservations[].Instances[]' | head",
        "pip install aws cdk lib",
        "cd aws modules",
        "git commit -m 'aws ec2 stop-instances'",
        "which aws",
    ],
)
def test_aws_commands_that_only_read_pass(command: str) -> None:
    assert destructive_command(command) is None
