"""Destructive-change rules for the gate (FR-55): a plan that deletes data stops for a human.

Read-only, no contract needed. A Terraform plan that deletes or replaces a resource holding
data (a database, bucket, volume, file system, key, VPC, backup vault, audit log), or turns off
a guard that keeps data recoverable (deletion protection, the final snapshot, backups, log
retention), is BLOCK until a human lists the address in `contracts.allow_destroy` in
`.posturanet.yml`. That file is reviewed like code, and the agent hook tells agents not to edit
it themselves.

`destructive_command` is the same idea for shell commands a coding agent is about to run
(`terraform destroy`, `apply -auto-approve`, `aws rds delete-db-instance` and similar), and for
AWS CLI calls that open access without a reviewed change (FR-61).
"""

from __future__ import annotations

import re
from fnmatch import fnmatchcase
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from posturanet.gate import ContractResult

CONFIG_FILE = ".posturanet.yml"

# Resources whose delete or replace loses data or something hard to rebuild. Sorted.
STATEFUL = frozenset(
    {
        "aws_backup_vault",
        "aws_cloudtrail",
        "aws_cloudwatch_log_group",
        "aws_db_cluster_snapshot",
        "aws_db_instance",
        "aws_db_snapshot",
        "aws_docdb_cluster",
        "aws_dynamodb_table",
        "aws_ebs_snapshot",
        "aws_ebs_volume",
        "aws_ecr_repository",
        "aws_efs_file_system",
        "aws_elasticache_cluster",
        "aws_elasticache_replication_group",
        "aws_elasticsearch_domain",
        "aws_fsx_lustre_file_system",
        "aws_fsx_ontap_file_system",
        "aws_fsx_windows_file_system",
        "aws_kinesis_stream",
        "aws_kms_key",
        "aws_memorydb_cluster",
        "aws_neptune_cluster",
        "aws_opensearch_domain",
        "aws_rds_cluster",
        "aws_redshift_cluster",
        "aws_route53_zone",
        "aws_s3_bucket",
        "aws_secretsmanager_secret",
        "aws_sqs_queue",
        "aws_vpc",
    }
)


def _turned_off(before: Any, after: Any) -> bool:
    return before is True and after is False


def _turned_on(before: Any, after: Any) -> bool:
    return before is not True and after is True


def _zeroed(before: Any, after: Any) -> bool:
    return isinstance(before, int) and before > 0 and after == 0


def _shortened(before: Any, after: Any) -> bool:
    if not isinstance(before, int) or not isinstance(after, int) or after == 0:
        return False
    return before == 0 or after < before  # 0: kept forever


# attribute -> (test on before/after, what the change does)
GUARDS = {
    "deletion_protection": (_turned_off, "turns off deletion protection"),
    "deletion_protection_enabled": (_turned_off, "turns off deletion protection"),
    "skip_final_snapshot": (_turned_on, "skips the final snapshot on delete"),
    "force_destroy": (_turned_on, "allows deleting it with everything in it (force_destroy)"),
    "backup_retention_period": (_zeroed, "turns off automated backups"),
    "retention_in_days": (_shortened, "deletes older logs by keeping them for less time"),
}


def approved(address: str, allow: list[str]) -> bool:
    return any(fnmatchcase(address, pattern) for pattern in allow)


def judge_plan(changes: list[dict[str, Any]], allow: list[str]) -> list[ContractResult]:
    """One BLOCK result per resource the plan would destroy or leave unrecoverable."""
    from posturanet.gate import ContractResult, Violation

    results: list[ContractResult] = []
    for rc in sorted(changes, key=lambda r: str(r.get("address"))):
        address, kind = str(rc.get("address")), str(rc.get("type"))
        change = rc.get("change") or {}
        actions = change.get("actions") or []
        before, after = change.get("before") or {}, change.get("after") or {}
        unknown = change.get("after_unknown") or {}
        problems: list[str] = []
        if "delete" in actions and kind in STATEFUL:
            verb = "replaces" if "create" in actions else "deletes"
            problems.append(f"the plan {verb} this {kind} (the data in it is lost)")
        if "update" in actions:
            for attr, (test, what) in GUARDS.items():
                if attr in after and not unknown.get(attr) and test(before.get(attr), after[attr]):
                    problems.append(f"the plan {what} ({attr})")
        if not problems or approved(address, allow):
            continue
        result = ContractResult(address, CONFIG_FILE, "BLOCK", subject="change")
        result.violations = [Violation(p) for p in problems]
        result.reasons = problems
        result.rule = "destructive"
        result.fix = (
            f"if this is intended, a human adds {address!r} to contracts.allow_destroy "
            f"in {CONFIG_FILE} in the same PR"
        )
        results.append(result)
    return results


# Shell commands that destroy infrastructure or apply without a human looking at the plan.
_SEP = r"[^|;&\n]*"
_COMMANDS = [
    # `(?<!-)`: the `destroy` subcommand, not `plan -destroy`
    (rf"\b(terraform|tofu){_SEP}(?<!-)\bdestroy\b", "destroys every resource in the state"),
    (rf"\b(terraform|tofu){_SEP}\bapply\b{_SEP}-destroy\b", "destroys every resource in the state"),
    (
        rf"\b(terraform|tofu){_SEP}\bapply\b{_SEP}-auto-approve\b",
        "applies without a human reviewing the plan",
    ),
    # TF_CLI_ARGS / TF_CLI_ARGS_apply add flags without them appearing after `apply`
    (
        r"\bTF_CLI_ARGS\w*=\S*-(auto-approve|destroy)\b",
        "applies without a human reviewing the plan",
    ),
    # plan and apply chained in one command: nobody reads the plan in between
    (
        rf"\b(terraform|tofu){_SEP}\bplan\b.*[;&|\n].*\b(terraform|tofu){_SEP}\bapply\b",
        "applies a plan in the same command that made it, before a human reviewed it",
    ),
    (rf"\bpulumi{_SEP}(?<!-)\b(destroy|down)\b", "destroys every resource in the stack"),
    (
        rf"\bpulumi{_SEP}\b(up|update)\b{_SEP}(\s-y\b|--yes\b|--skip-preview\b)",
        "applies without a human reviewing the preview",
    ),
    (rf"\bcdk{_SEP}(?<!-)\bdestroy\b", "deletes the CloudFormation stacks"),
    (
        rf"\bcdk{_SEP}\bdeploy\b{_SEP}--require-approval[ =]never\b",
        "deploys without a human approving the changes",
    ),
    (rf"\baws{_SEP}\bcloudformation\s+delete-stack\b", "deletes a CloudFormation stack"),
    (
        # the services in STATEFUL, by their delete calls
        rf"\baws{_SEP}\b(rds\s+delete-db-(instance|cluster|snapshot|cluster-snapshot)"
        r"|(docdb|neptune)\s+delete-db-cluster|dynamodb\s+delete-(table|backup)"
        r"|ec2\s+delete-(volume|snapshot|vpc)|efs\s+delete-file-system"
        r"|fsx\s+delete-file-system|kms\s+schedule-key-deletion"
        r"|s3\s+rb|s3api\s+delete-(bucket|objects)|backup\s+delete-(backup-vault|recovery-point)"
        r"|logs\s+delete-log-group|cloudtrail\s+delete-trail|ecr\s+delete-repository"
        r"|secretsmanager\s+delete-secret|elasticache\s+delete-(cache-cluster|replication-group)"
        r"|memorydb\s+delete-cluster|redshift\s+delete-cluster|kinesis\s+delete-stream"
        r"|sqs\s+delete-queue|route53\s+delete-hosted-zone|opensearch\s+delete-domain"
        r"|es\s+delete-elasticsearch-domain)\b",
        "deletes stored data",
    ),
    (
        # `#`: a flag in a trailing comment doesn't count
        rf"\baws{_SEP}\bs3\s+rm\b(?![^|;&\n#]*\s--dryrun(\s|$)){_SEP}--recursive\b",
        "deletes every object under the prefix",
    ),
    (
        rf"\b(terraform|tofu){_SEP}\bstate\s+rm\b",
        "makes Terraform forget a resource, so nothing manages it any more",
    ),
    (rf"\b(terraform|tofu){_SEP}\bstate\s+push\b", "overwrites the Terraform state"),
    # access opened from the command line, where no plan or pull request shows it
    (
        rf"\baws{_SEP}\bec2\s+(authorize-security-group-ingress|modify-security-group-rules)\b"
        rf"{_SEP}(\b\d+\.\d+\.\d+\.\d+/[0-7]\b|::/\d\b)",
        "opens a port to the internet",
    ),
    (
        rf"\baws{_SEP}\biam\s+attach-(user|role|group)-policy\b{_SEP}"
        r"\b(AdministratorAccess|PowerUserAccess|IAMFullAccess)\b",
        "grants broad IAM permissions",
    ),
    (
        rf"\baws{_SEP}\biam\s+(put-(user|role|group)-policy|create-policy(-version)?)\b{_SEP}"
        r"Action\\?\"\s*:\s*\[?\s*\\?\"(iam:)?\*",
        "grants broad IAM permissions",
    ),
    (
        rf"\baws{_SEP}\b(s3api|s3control)\s+(delete-public-access-block"
        rf"|put-public-access-block\b{_SEP}\bfalse)\b",
        "turns off a public access block",
    ),
    (
        rf"\baws{_SEP}\bs3(api)?\s{_SEP}--acl[ =](public-read|authenticated-read)",
        "makes objects public",
    ),
    (rf"\baws{_SEP}\s--publicly-accessible\b", "makes a database reachable from the internet"),
]
# A search for a command's text isn't the command. The argument ends at anything that could start
# another command, and the whole exemption is off when something in the line can run text.
_SEARCH = re.compile(r"(?m)(^|[|;&(])\s*([ef]?grep|rg)\s[^|;&\n`$<>()]*")
_RUNS_TEXT = re.compile(
    r"\b(ba|z|da|k)?sh\b|\b(xargs|eval|source|python\d?|perl|ruby|node)\b|--pre\b"
)


def destructive_command(command: str) -> str | None:
    """What `command` would do, if it destroys infrastructure or data, or opens access."""
    if not _RUNS_TEXT.search(command):
        command = _SEARCH.sub(r"\1", command)
    for pattern, what in _COMMANDS:
        if re.search(pattern, command):
            return what
    return None
