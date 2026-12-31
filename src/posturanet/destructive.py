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

# Key under which `source_diff` lists the arguments of a nested block it couldn't read.
NESTED_UNKNOWN = "(expressions)"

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


def _reduced(before: Any, after: Any) -> bool:
    return isinstance(before, int) and isinstance(after, int) and after < before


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
    "backup_retention_period": (_reduced, "turns off or shortens automated backups"),
    "snapshot_retention_limit": (_reduced, "turns off or shortens automated backups"),
    "automated_snapshot_retention_period": (_reduced, "turns off or shortens automated backups"),
    "retention_in_days": (_shortened, "deletes older logs by keeping them for less time"),
}


# type -> (attribute, what it records). Off is a problem on a new resource too.
MONITORS = {
    "aws_cloudtrail": ("enable_logging", "the audit log"),
    "aws_config_configuration_recorder_status": ("is_enabled", "the record of config changes"),
    "aws_guardduty_detector": ("enable", "threat detection"),
}


def _expires_all(values: dict[str, Any]) -> float | None:
    """Days until a lifecycle rule deletes every object in the bucket; None when none does."""
    days: list[float] = []
    for r in values.get("rule") or values.get("lifecycle_rule") or []:
        if r.get("status") != "Enabled" and r.get("enabled") is not True:
            continue
        # NESTED_UNKNOWN: a filter written as an expression is a filter
        limits = [r.get("prefix"), "prefix" in (r.get(NESTED_UNKNOWN) or [])]
        limits += [r.get("tags"), *(v for f in r.get("filter") or [] for v in f.values())]
        if any(limits):
            continue
        for e in r.get("expiration") or []:
            if e.get("date"):
                days.append(0)
            elif e.get("days"):
                days.append(float(e["days"]))
    return min(days, default=None)


def _expiry(rc: dict[str, Any], new_buckets: set[Any]) -> list[str]:
    """Objects already in the bucket are deleted once they are older than the rule allows."""
    if rc.get("type") not in ("aws_s3_bucket_lifecycle_configuration", "aws_s3_bucket"):
        return []
    change = rc["change"]
    before, after = change.get("before") or {}, change.get("after") or {}
    name = after.get("bucket")
    if new_buckets and (name is None or name in new_buckets):
        return []  # the bucket is new too: there is nothing in it to lose
    old, new = _expires_all(before), _expires_all(after)
    if new is None or old is not None and new >= old:
        return []
    when = f"after {new:g} day{'s' * (new != 1)}" if new else "on a set date"
    return [f"the plan deletes every object in the bucket {when} (lifecycle rule)"]


def approved(address: str, allow: list[str]) -> bool:
    return any(fnmatchcase(address, pattern) for pattern in allow)


def judge_plan(changes: list[dict[str, Any]], allow: list[str]) -> list[ContractResult]:
    """One BLOCK result per resource the plan would destroy or leave unrecoverable."""
    from posturanet.gate import ContractResult, Violation

    new_buckets = {
        (rc["change"].get("after") or {}).get("bucket")
        for rc in changes
        if rc.get("type") == "aws_s3_bucket" and rc["change"].get("actions") == ["create"]
    }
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
        attr, what = MONITORS.get(kind, ("", ""))
        if after.get(attr) is False and before.get(attr) is not False:
            verb = "stops" if before else "creates it with the switch off, so nothing starts"
            problems.append(f"the plan {verb} {what} ({attr})")
        problems += _expiry(rc, new_buckets)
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


def _tool(names: str) -> str:
    """The first call of a tool in each part of a command line. Committing to the first one (an
    atomic group) keeps a long command from taking minutes, and a hook that hangs checks nothing."""
    return rf"(?:^|[|;&\n])(?>[^|;&\n]*?\b(?:{names})\b)"


_AWS, _CDK, _PULUMI, _TF = (_tool(n) for n in ("aws", "cdk", "pulumi", "terraform|tofu|terragrunt"))
_COMMANDS = [
    # `(?<!-)`: the `destroy` subcommand, not `plan -destroy`
    (rf"{_TF}{_SEP}(?<!-)\bdestroy\b", "destroys every resource in the state"),
    (rf"{_TF}(?>{_SEP}?\bapply\b){_SEP}-destroy\b", "destroys every resource in the state"),
    (
        rf"{_TF}(?>{_SEP}?\bapply\b){_SEP}-auto-approve\b",
        "applies without a human reviewing the plan",
    ),
    # TF_CLI_ARGS / TF_CLI_ARGS_apply add flags without them appearing after `apply`
    (
        r"\bTF_CLI_ARGS\w*=\S*-(auto-approve|destroy)\b",
        "applies without a human reviewing the plan",
    ),
    (rf"{_PULUMI}{_SEP}(?<!-)\b(destroy|down)\b", "destroys every resource in the stack"),
    (
        rf"{_PULUMI}(?>{_SEP}?\b(up|update)\b){_SEP}(\s-y\b|--yes\b|--skip-preview\b)",
        "applies without a human reviewing the preview",
    ),
    (rf"{_CDK}{_SEP}(?<!-)\bdestroy\b", "deletes the CloudFormation stacks"),
    (
        rf"{_CDK}(?>{_SEP}?\bdeploy\b){_SEP}--require-approval[ =]never\b",
        "deploys without a human approving the changes",
    ),
    (rf"{_AWS}{_SEP}\bcloudformation\s+delete-stack\b", "deletes a CloudFormation stack"),
    (
        # the services in STATEFUL, by their delete calls
        rf"{_AWS}{_SEP}\b(rds\s+delete-db-(instance|cluster|snapshot|cluster-snapshot)"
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
        rf"{_AWS}{_SEP}\bec2\s+terminate-instances\b(?!{_SEP}\s--dry-run\b)",
        "terminates servers, and usually deletes their disks",
    ),
    (
        # `#`: a flag in a trailing comment doesn't count
        rf"{_AWS}{_SEP}\bs3\s+rm\b(?![^|;&\n#]*\s--dryrun(\s|$)){_SEP}--recursive\b",
        "deletes every object under the prefix",
    ),
    (
        rf"{_TF}{_SEP}\bstate\s+rm\b",
        "makes Terraform forget a resource, so nothing manages it any more",
    ),
    (rf"{_TF}{_SEP}\bstate\s+push\b", "overwrites the Terraform state"),
    # access opened from the command line, where no plan or pull request shows it
    (
        rf"{_AWS}(?>{_SEP}?\bec2\s+(authorize-security-group-ingress|modify-security-group-rules)\b)"
        rf"{_SEP}(\b\d+\.\d+\.\d+\.\d+/[0-7]\b|::/\d\b)",
        "opens a port to the internet",
    ),
    (
        rf"{_AWS}(?>{_SEP}?\biam\s+attach-(user|role|group)-policy\b){_SEP}"
        r"\b(AdministratorAccess|PowerUserAccess|IAMFullAccess)\b",
        "grants broad IAM permissions",
    ),
    (
        rf"{_AWS}(?>{_SEP}?\biam\s+(put-(user|role|group)-policy|create-policy(-version)?)\b){_SEP}"
        r"Action\\?\"\s*:\s*\[?\s*\\?\"(iam:)?\*",
        "grants broad IAM permissions",
    ),
    (
        rf"{_AWS}{_SEP}\biam\s+(create-access-key|(create|update)-login-profile)\b",
        "creates a sign-in for an IAM user that works until someone removes it",
    ),
    (
        rf"{_AWS}{_SEP}\b(s3api|s3control)\s+(delete-public-access-block"
        rf"|put-public-access-block\b{_SEP}\bfalse)\b",
        "turns off a public access block",
    ),
    (
        rf"{_AWS}(?>{_SEP}?\bs3(api)?\s){_SEP}--acl[ =](public-read|authenticated-read)",
        "makes objects public",
    ),
    (rf"{_AWS}{_SEP}\s--publicly-accessible\b", "makes a database reachable from the internet"),
    (
        rf"{_AWS}(?>{_SEP}?\blambda\s+(create|update)-function-url-config\b){_SEP}"
        r"--auth-type[ =]NONE\b",
        "lets anyone on the internet call the function",
    ),
    (
        rf"{_AWS}{_SEP}\b(cloudtrail\s+stop-logging|guardduty\s+delete-detector"
        r"|configservice\s+(stop|delete)-configuration-recorder"
        r"|cloudwatch\s+(disable-alarm-actions|delete-alarms))\b",
        "turns off a log or alarm that records what happens in the account",
    ),
    (
        rf"{_AWS}(?>{_SEP}?\brds\s+modify-db-(instance|cluster)\b){_SEP}"
        r"(--no-deletion-protection\b|--backup-retention-period[ =]0\b)",
        "turns off a guard that keeps the database recoverable",
    ),
]
# A search for a command's text isn't the command. The argument ends at anything that could start
# another command, and the whole exemption is off when something in the line can run text.
_SEARCH = re.compile(r"(?m)(^|[|;&(])\s*([ef]?grep|rg)\s[^|;&\n`$<>()]*")
_RUNS_TEXT = re.compile(
    r"\b(ba|z|da|k)?sh\b|\b(xargs|eval|source|python\d?|perl|ruby|node)\b|--(pre|hostname-bin)\b"
)
# A whole command line made only of commands that can't run their arguments, such as a commit whose
# message mentions `terraform destroy`. Read from its first character so the quotes can't get out of
# step, and by the rules both Bash and PowerShell share: a backslash before a quote, `@'` and curly
# quotes mean different things in the two, so those lines are judged like any other.
_QUOTED = r"""'[^']*'|"(?:[^"\\`$]|\\(?!["']))*\""""
_HEREDOC = r"""\"\$\(cat <<'EOF'\n(?:(?!\nEOF)[^\r])*\nEOF\n\)\""""
_WORDS = rf"""(?:{_HEREDOC}|{_QUOTED}|[^'"\\`$<>()|;&#@\n]|\\(?!["'])|@(?!["']))*+"""
_HARMLESS = r"(?:cd|echo|printf|head|tail|wc|[ef]?grep|rg|git\s+(?:add|commit))"
_INERT = re.compile(
    rf"\s*{_HARMLESS}(?=\s){_WORDS}(?:(?:&&|\|\||[;|\n])\s*{_HARMLESS}(?=\s){_WORDS})*+\s*"
)
_CURLY = re.compile("[\u2018-\u201e]")


_PLAN = re.compile(rf"{_TF}{_SEP}\bplan\b")
_APPLY = re.compile(rf"{_TF}{_SEP}\bapply\b")
# Python that changes AWS through the SDK. The client may sit in a variable, so the method's name
# decides. Names plain Python objects also have (`.add(`, `.update(`, `.remove(`) aren't here.
_PYTHON = re.compile(r"\bpython[\d.]*\b")
_SDK_DELETE = re.compile(r"\.(delete|terminate)(_\w+)?\(")
_SDK_CHANGE = re.compile(
    r"\.(?!add_argument\(|add_mutually|add_subparsers|create_(default_)?session\("
    r"|start_(query|live_tail|new_thread)|stop_query|set_(stream_logger|index|default|defaults)\("
    r"|run_(until_complete|in_executor|forever)\()"
    r"((abort|accept|activate|add|allocate|apply|assign|associate|attach|authorize|batch_delete"
    r"|batch_write|cancel|change|copy|create|deactivate|deploy|deregister|detach|disable"
    r"|disassociate|enable|execute|grant|import|invoke|modify|move|promote|publish|purge|put"
    r"|reboot|register|release|remove|replace|reset|restore|resume|retire|revoke|rotate|run"
    r"|schedule|send|set|share|start|stop|suspend|swap|tag|transact_write|transfer|untag|update"
    r"|upgrade|upload)_\w+|invoke|publish|reboot)\("
)
# SQL that loses data, handed to a database client on the command line, in a pipe or a heredoc.
_SQL_CLIENT = re.compile(
    r"\b(psql|mysql|mariadb|sqlcmd|redshift-data|cqlsh|clickhouse(-client)?|cockroach|snowsql)\b"
)
_MONGO_CLIENT = re.compile(r"\bmongo(sh)?\b")
_MONGO_DELETE = re.compile(
    r"\.(drop(Database|Indexes)?|(delete|remove)(Many|One)?)\(\s*(\{\s*\}\s*[,)]|\))"
)
_MONGO_ACCESS = re.compile(r"\.((create|update|drop)(User|Role)|grant\w+|shutdownServer)\(")
_REDIS_CLIENT = re.compile(r"\b(redis|valkey|keydb)-cli\b")
_REDIS_DELETE = re.compile(r"\b(flushall|flushdb)\b", re.IGNORECASE)
_REDIS_SETUP = re.compile(
    r"\b(config\s+(set|rewrite)|acl\s+(setuser|deluser|load)|module\s+load|replicaof|slaveof"
    r"|swapdb|shutdown)\b",
    re.IGNORECASE,
)
_REDIS_OPEN = re.compile(r"\bprotected-mode[\"'\s=]+no\b", re.IGNORECASE)
_SQL_DELETE = re.compile(
    r"\bdrop\s+(database|schema|table)\b|\btruncate\s+(table\s+)?[\w\"]"
    r"|\bdelete\s+from\s+[\w.]+\s*([;\"']|$)",
    re.IGNORECASE | re.MULTILINE,
)
_DROPS_DB = re.compile(r"(^|[|;&\n])\s*(sudo\s+)?dropdb\s(?!\s*--help)")
# A policy written on the command line that lets everyone in. `\\?`: the quotes may be escaped.
_EVERYONE = re.compile(
    r"Principal\\?\"\s*+:\s*+(\{\s*+\\?\"AWS\\?\"\s*+:\s*+)?(\[\s*+)?\\?\"\*\\?\""
)
_ALLOW = re.compile(r"Effect\\?\"\s*+:\s*+\\?\"Allow")
_POLICY_FILE = re.compile(
    r"--(policy|(assume-role-)?policy-document|access-policies|resource-policy)[ =][\"']?fileb?://"
)
# Kubernetes objects that take stored data, or everything inside them, with them.
_KUBE_KINDS = re.compile(
    r"(namespaces?|ns|pvc?|persistentvolume(claim)?s?|crds?|customresourcedefinitions?)([./,].*)?"
)
_OBJECT_TOOLS = {
    "rclone": {"purge", "delete"},
    "s5cmd": {"rm", "rb"},
    "s3cmd": {"del", "rm", "rb"},
}


def _by_words(command: str) -> str | None:
    """Rules that need several words of one command, in any order. Read word by word: as patterns
    they take minutes on a long command."""
    for part in re.split(r"[|;&\n]", command):
        words = [w.strip("\"'()`$") for w in part.split(" #")[0].split()]
        have = set(words)
        tools = {w.rsplit("/", 1)[-1] for w in have}
        dry = any(w.startswith(("--dry-run", "--dryrun")) and w[-5:] != "=none" for w in have)
        if "terragrunt" in tools and "apply" in have:
            silent = {"--non-interactive", "--terragrunt-non-interactive"}
            if have & {"run-all", "--all", "-a", *silent}:  # `run-all` approves every module
                return "applies without a human reviewing the plan"
        if tools & {"kubectl", "oc"} and "delete" in have and not dry:
            kinds = words[words.index("delete") + 1 :]
            if "--all" in have or any(_KUBE_KINDS.fullmatch(w) for w in kinds):
                return "deletes everything in it, and usually the stored data"
        if not dry and any(t in tools and have & verbs for t, verbs in _OBJECT_TOOLS.items()):
            return "deletes stored objects"
        if "aws" not in tools:
            continue
        if "put-bucket-versioning" in have and "Suspended" in part:
            return "stops keeping old versions, so an overwritten or deleted object is lost"
        if have & {"put-bucket-lifecycle", "put-bucket-lifecycle-configuration"}:
            return "changes the rules that delete objects in the bucket"
        if (
            any(
                re.fullmatch(r"modify-(db(-cluster)?-snapshot|snapshot|image)-attribute", w)
                for w in have
            )
            and "all" in re.split(r"[\s\"'\[\]{}=:,\\]+", part)
            and "remove" not in part.lower()
        ):
            return "shares a snapshot or machine image with everyone"
        if _POLICY_FILE.search(part):
            return "changes who has access, from a file this check doesn't read"
        if _EVERYONE.search(command) and _ALLOW.search(command):
            return "lets everyone in with a policy (Principal *)"
    return None


# AWS CLI operations that only read. Anything else asks, so a dangerous one needs no own rule.
_AWS_READS = re.compile(
    r"(describe|get|list|head|lookup|search|filter|batch-get|batch-describe|query|scan|select|view"
    r"|simulate|validate|estimate|preview|check|wait|tail|help|ls|presign|start-query|stop-query"
    r"|decode-authorization-message|update-kubeconfig|start-live-tail|generate-credential-report"
    r"|generate-service-last-accessed-details)(-.*)?"
)
_AWS_LOCAL = {"configure", "help", "history", "login", "logout", "sso", "sts"}
_AWS_FLAGS = {"--debug", "--no-verify-ssl", "--no-paginate", "--no-sign-request", "--no-cli-pager"}
_AWS_FLAGS |= {"--no-cli-auto-prompt", "--cli-auto-prompt"}
_AWS_DRY = {"--dry-run", "--dryrun", "--generate-cli-skeleton", "--version", "help", "--help"}
# Words before `aws` in one command that mean it isn't being run.
_NOT_RUN = {"add", "cat", "cd", "cp", "diff", "gh", "git", "install", "less", "ls", "man", "mkdir"}
_NOT_RUN |= {
    "mv",
    "nano",
    "remove",
    "rm",
    "tar",
    "touch",
    "tree",
    "uninstall",
    "vi",
    "vim",
    "which",
}


def _aws_words(words: list[str]) -> list[str]:
    """The service, the operation and what follows, without the global options before them."""
    found: list[str] = []
    skip = False
    for i, w in enumerate(words):
        if skip:
            skip = False
        elif w.startswith("-") and w not in _AWS_DRY:
            skip = "=" not in w and w not in _AWS_FLAGS
        else:
            found.append(w)
            if len(found) == 2:
                return [*found, *words[i + 1 :]]
    return found


def _changes_aws(command: str) -> str | None:
    """Does the command line run an AWS CLI operation that isn't known to only read?"""
    for part in re.split(r"[|;&\n()`]", command):
        words = [w.strip("\"'$") for w in part.split(" #")[0].split()]
        if not _RUNS_TEXT.search(part):  # `pip install aws ...` runs nothing after `install`
            stop = next((i for i, w in enumerate(words) if w in _NOT_RUN), len(words))
            if "aws" not in words[:stop]:
                words = [w for w in words if w != "aws"]
        for i, w in enumerate(words):
            if re.split(r"[/\\]", w)[-1].split(":")[0] not in ("aws", "aws.exe", "aws-cli"):
                continue
            service, op, *rest = [*_aws_words(words[i + 1 :]), "", ""]
            if not service or _AWS_DRY & {service, op, *rest} or service in _AWS_LOCAL:
                continue
            if service == "s3" and op in ("cp", "sync", "mv"):
                paths = [x for x in rest if not x.startswith("-")]
                if op != "mv" and len(paths) > 1 and not paths[1].startswith(("s3://", "$")):
                    continue  # a download
            elif _AWS_READS.fullmatch(op):
                continue
            return f"changes AWS directly (aws {service} {op}), outside the reviewed code".replace(
                "  ", " "
            )
    return None


# Other infrastructure tools, judged the same way: what isn't known to only read asks.
_DRY = re.compile(r"--dry-run(=(?!none).*)?|--help|-h|help")
_CLOUD_WRITES = re.compile(
    r"(add|attach|create|delete|deploy|detach|disable|enable|import|invoke|move|patch|purge|remove"
    r"|reset|restart|restore|resize|rm|run|set|start|stop|submit|undelete|update|upload)(-.*)?"
)
_CLOUD_READS = re.compile(
    r"(list|describe|show|get|print|read|tail|ls|cat|du|hash|stat|log|version|info|query|download"
    r"|help|wait|exists|check|validate|lint)(-.*)?"
)
_KUBE_READS = {"get", "describe", "logs", "top", "explain", "diff", "version", "cluster-info"}
_KUBE_READS |= {"api-resources", "api-versions", "wait", "config", "port-forward", "completion"}
_KUBE_READS |= {"kustomize", "options", "events", "whoami", "status", "project", "projects"}
_HELM_READS = {"list", "ls", "status", "get", "history", "show", "template", "lint", "dependency"}
_HELM_READS |= {"dep", "package", "pull", "repo", "search", "version", "env", "verify", "create"}
_HELM_READS |= {"completion", "diff"}
_CLOUD_LOCAL = {
    "gcloud": {"auth", "config", "components", "info", "init", "topic", "version"},
    "az": {"login", "logout", "config", "configure", "find", "version", "upgrade", "extension"},
}
_PLATFORMS = {
    "kubectl": "the cluster",
    "oc": "the cluster",
    "helm": "the cluster",
    "gcloud": "Google Cloud",
    "gsutil": "Google Cloud",
    "az": "Azure",
    "vault": "Vault",
    "bao": "Vault",
}
_VAULT_READS = {"read", "list", "status", "login", "version", "print", "path-help", "unwrap"}
_VAULT_READS |= {"agent", "proxy", "server", "debug", "monitor", "events", "ssh"}
_VAULT_THEN = {"list", "get", "read", "lookup", "renew", "fmt", "members", "key-status", "status"}
_VAULT_THEN |= {"capabilities"}
# Words that can come before the command that really runs.
_BEFORE_COMMAND = re.compile(
    r"\w+=.*|-.*|\d+\w?|sudo|env|time|nohup|command|exec|timeout|xargs|watch|if|then|else|do|while"
    r"|until|!|\{|((ba|z|da|k)?sh)"
)


def _called(words: list[str], tools: set[str]) -> tuple[str, list[str]] | None:
    """The tool a simple command runs, and its arguments. None when it runs something else."""
    for i, w in enumerate(words):
        name = re.split(r"[/\\]", w)[-1].removesuffix(".exe")
        if name in tools:
            return name, words[i + 1 :]
        if not _BEFORE_COMMAND.fullmatch(w) and "sudo" not in words[:i] and "--" not in words[i:]:
            return None
    return None


def _changes_platform(command: str) -> str | None:
    """Does the command line change a cluster, Google Cloud or Azure directly?"""
    for part in re.split(r"[|;&\n()`]", command):
        words = [w.strip("\"'$") for w in part.split(" #")[0].split()]
        call = _called(words, set(_PLATFORMS))
        if call is None:
            continue
        tool, args = call
        verbs = _aws_words(args)
        if not verbs or any(_DRY.fullmatch(a) for a in args):
            continue
        verb, then = verbs[0], verbs[1] if len(verbs) > 1 else ""
        if tool in ("kubectl", "oc"):
            safe = verb in _KUBE_READS
            safe |= (verb, then) in {("auth", "can-i"), ("auth", "whoami")}
            safe |= verb == "rollout" and then in ("status", "history")
        elif tool == "helm":
            safe = verb in _HELM_READS
        elif tool in ("vault", "bao"):
            safe = verb in _VAULT_READS or then in _VAULT_THEN
            safe |= then == "metadata" and "get" in verbs[2:3]
        else:
            # `cp gs://bucket/file ./file` downloads
            paths = [a for a in args if not a.startswith("-")]
            copies = "cp" in paths or "rsync" in paths
            safe = copies and not paths[-1].startswith(("gs://", "$"))
            safe |= verb in _CLOUD_LOCAL.get(tool, set()) or (verb, then) == ("account", "set")
            if not safe:
                known = (
                    w for w in paths if _CLOUD_WRITES.fullmatch(w) or _CLOUD_READS.fullmatch(w)
                )
                safe = not _CLOUD_WRITES.fullmatch(next(known, "set"))
        if not safe:
            where = _PLATFORMS[tool]
            return f"changes {where} directly ({tool} {verb}), outside the reviewed code"
    return None


_PROTECTED = re.compile(r"(main|master|trunk|prod|production|release([/-].*)?)")
_DOCKER_SOCKET = "docker.sock"


def _git_push(args: list[str]) -> str | None:
    """A push that rewrites or deletes a shared branch."""
    flags = [a for a in args if a.startswith("-")]
    refs = [a for a in args if not a.startswith("-")][1:]  # the first is the remote
    short = {c for f in flags if re.fullmatch(r"-[a-zA-Z]+", f) for c in f[1:]}
    hard = "--force" in flags or "--mirror" in flags or "f" in short
    lease = any(f.startswith("--force-with-lease") for f in flags)
    deletes = "--delete" in flags or "d" in short
    if "--dry-run" in flags or "n" in short:
        return None
    if hard and all(r == "HEAD" for r in refs):
        return "overwrites the branch on the server, and doesn't say which branch"
    for r in refs:
        target = r.rsplit(":", 1)[-1].lstrip("+").removeprefix("refs/heads/")
        if _PROTECTED.fullmatch(target):
            if deletes or r.startswith(":"):
                return f"deletes the shared branch {target}"
            if hard or lease or r.startswith("+"):
                return f"overwrites the history of the shared branch {target}"
    return None


def _github(args: list[str]) -> str | None:
    have = set(args)
    if {"repo", "edit"} <= have and ({"public", "--visibility=public"} & have):
        return "makes the repository public"
    if {"repo", "create"} <= have and "--public" in have:
        return "publishes a repository to everyone"
    if {"repo", "delete"} <= have:
        return "deletes the repository"
    if {"pr", "merge"} <= have and "--admin" in have:
        return "merges past the branch's required checks"
    if args[:1] == ["api"] and {"DELETE", "-XDELETE", "--method=DELETE"} & have:
        return "deletes something on GitHub"
    return None


def _docker(args: list[str], part: str) -> str | None:
    if "run" not in args and "create" not in args:
        return None
    mounts = [b for a, b in zip(args, args[1:], strict=False) if a in ("-v", "--volume")]
    mounts += [a.split("=", 1)[1] for a in args if a.startswith(("-v=", "--volume="))]
    if any(m.startswith("/:") for m in mounts):
        return "gives a container the whole disk of this computer"
    published = any(re.match(r"(-p|--publish(-all)?|-P)([=\d].*)?$", a) for a in args)
    if _DOCKER_SOCKET in part and (published or re.search(r"--net(work)?[= ]host\b", part)):
        return "puts control of Docker on a network port, and with it this computer"
    return None


def _shared_tools(command: str) -> str | None:
    """Git, GitHub and Docker commands that are hard to undo or open something up."""
    for part in re.split(r"[|;&\n()`]", command):
        words = [w.strip("\"'$") for w in part.split(" #")[0].split()]
        call = _called(words, {"git", "gh", "docker", "podman"})
        if call is None:
            continue
        tool, args = call
        if tool == "git" and "push" in args:
            what = _git_push(args[args.index("push") + 1 :])
        else:
            what = _github(args) if tool == "gh" else _docker(args, part)
        if what:
            return what
    return None


_SQL_ACCESS = re.compile(
    r"\bgrant\s+[\w\s,]+\s(on|to)\s|\b(alter|create)\s+(role|user)\b", re.IGNORECASE
)
_SQL_UPDATE = re.compile(r"\bupdate\s+[\w.\"\\`]+\s+set\b", re.IGNORECASE)


def _changes_database(command: str) -> str | None:
    if _MONGO_CLIENT.search(command):
        if _MONGO_DELETE.search(command):
            return "deletes data from a database"
        if _MONGO_ACCESS.search(command):
            return "changes who can use the database"
    if re.search(r"\bmongorestore\b", command) and re.search(r"\s--drop\b", command):
        return "deletes data from a database"
    if _REDIS_OPEN.search(command):
        return "lets anyone who can reach the server use the database without a password"
    if _REDIS_CLIENT.search(command):
        if _REDIS_DELETE.search(command):
            return "deletes data from a database"
        if _REDIS_SETUP.search(command):
            return "changes how the database server runs, or who can use it"
    if not _SQL_CLIENT.search(command):
        return None
    for statement in command.split(";"):
        if (m := _SQL_UPDATE.search(statement)) and not re.search(
            r"\bwhere\b", statement[m.end() :], re.IGNORECASE
        ):
            return "changes every row of a database table (no WHERE)"
        if _SQL_ACCESS.search(statement):
            return "changes who can use the database"
    return None


# Decoded text handed to a shell: `| base64 -d | sh`, `bash -c "$(... | base64 -d)"`.
_DECODE = re.compile(r"\b(base64|openssl\s+(base64|enc))\s[^|;&\n)]*(?<=\s)(-\w*[dD]|--decode)\b")
_INTO_SHELL = re.compile(r"\|\s*(sudo\s+)?([\w./-]*/)?(ba|z|da|k)?sh\b")
_SHELL_READS = re.compile(r"\b(eval|source|(ba|z|da|k)?sh)\b[^|;&\n]*([$<]\(|`)")


# Services that record or stop attacks on a server.
_PROTECTS = re.compile(
    r"(auditd|auditbeat|falco[\w-]*|falcon-sensor|wazuh[\w-]*|osqueryd?|mdatp|sysmon|clamd|clamav[\w-]*"
    r"|fail2ban|apparmor|firewalld|ufw|nftables|iptables|r?syslogd?|rsyslog|syslog-ng"
    r"|systemd-journald|filebeat|fluentd|fluent-?bit|td-agent|splunk[\w-]*|datadog-agent"
    r"|amazon-cloudwatch-agent|sentinel(one|agent|d)?|windefend|mpssvc|eventlog)(\.service)?",
    re.IGNORECASE,
)
_SERVICE_TOOLS = {"systemctl", "service", "rc-service", "chkconfig", "update-rc.d", "initctl", "sc"}
_SERVICE_TOOLS |= {"sc.exe", "net", "stop-service", "set-service", "launchctl"}
_REMOVERS = {"apt", "apt-get", "yum", "dnf", "apk", "zypper", "dpkg", "rpm", "snap"}
_STOPS = {"stop", "disable", "mask", "kill", "off", "remove", "delete", "disabled", "unload"}
_REMOVES = {"remove", "purge", "erase", "autoremove", "del", "-e", "-r"}


def _stops_protection(command: str) -> str | None:
    """Stops what records or blocks attacks on a server, also when ssh or another tool carries the
    command there."""
    for part in re.split(r"[|;&\n()`]", command):
        words = [w.strip("\"'$") for w in part.split(" #")[0].split()]
        have = {w.lower() for w in words}
        tools = {re.split(r"[/\\]", w)[-1] for w in have}
        if any(_PROTECTS.fullmatch(w) for w in words) and (
            tools & {"pkill", "killall", "stop-service"}
            or tools & _SERVICE_TOOLS
            and have & _STOPS
            or tools & _REMOVERS
            and have & _REMOVES
        ):
            return "stops a service that records or blocks attacks on the server"
        if (
            {"ufw", "disable"} <= have
            or {"setenforce", "0"} <= have
            or "auditctl" in tools
            and (re.search(r"\s-e\s*0\b", part) or "-D" in words)
            or tools & {"iptables", "ip6tables"}
            and {"-F", "--flush"} & set(words)
            or {"nft", "flush"} <= have
            or "set-mppreference" in have
            and "disable" in part.lower()
        ):
            return "turns off a protection or an audit log on the server"
    return None


_ANSIBLE_READS = {"ping", "setup", "debug", "stat", "assert", "gather_facts", "service_facts"}
_ANSIBLE_READS |= {"package_facts", "getent", "slurp", "find", "wait_for", "win_ping", "fail"}
_SERVER_READS = {
    "uptime",
    "df",
    "du",
    "free",
    "cat",
    "ls",
    "hostname",
    "date",
    "id",
    "whoami",
    "ps",
}
_SERVER_READS |= {"uname", "tail", "head", "grep", "ss", "netstat", "journalctl", "lsblk", "stat"}


def _changes_servers(command: str) -> str | None:
    """An ad-hoc `ansible` run that isn't known to only read. Playbooks are files under review."""
    for part in re.split(r"[|;&\n()`]", command):
        text = part.split(" #")[0]
        words = [w.strip("\"'$") for w in text.split()]
        call = _called(words, {"ansible"})
        if call is None or not call[1]:
            continue
        options = set(re.sub(r"\"[^\"]*\"?|'[^']*'?", "", text).split())
        if {"--check", "-C", "--list-hosts", "--version", "--help", "-h"} & options:
            continue
        m = re.search(r"\s(?:-m|--module-name)[ =]?[\"']?([\w.]+)", text)
        module = m.group(1).rsplit(".", 1)[-1] if m else "command"
        if module in _ANSIBLE_READS:
            continue
        # an argument cut off here held `;`, `|` or `$(`, so it runs more than one program
        a = re.search(r"\s(?:-a|--args)[ =]?(?:\"([^\"]*)\"|'([^']*)'|([^\s\"']+))", text)
        run = ((a.group(1) or a.group(2) or a.group(3) or "") if a else "").split()
        reads = run[:1] and (run[0] in _SERVER_READS or run[:2] == ["systemctl", "status"])
        if module in ("command", "shell", "raw") and reads and not any(">" in w for w in run):
            continue
        return f"changes servers directly (ansible {module}), outside the reviewed code"
    return None


# Files that sign in to something. The public half of a key pair isn't one.
_SECRET_FILE = re.compile(
    r"(^|[/\\=@<])(\.(aws|kube|ssh|azure|gnupg|netrc|pgpass|git-credentials|vault-token|npmrc|pypirc"
    r"|terraform\.d)|\.docker/config\.json|\.config/(gcloud|gh)|id_(rsa|dsa|ecdsa|ed25519)"
    r"|\.env(\.(?!example|sample|template|dist|test)\w+)?|kubeconfig|credentials(\.\w+)?"
    r"|[\w.-]+\.(pem|p12|pfx|key|tfstate|tfvars))([/\\*].*)?$"
)
_SHARE_SITE = re.compile(
    r"\b(transfer\.sh|file\.io|0x0\.st|pastebin\.com|paste\.rs|termbin\.com|temp\.sh|bashupload\.com"
    r"|catbox\.moe|gofile\.io|ix\.io|sprunge\.us|dpaste\.(org|com)|webhook\.site|requestbin\.\w+)\b"
)
_READERS = {"tar", "zip", "7z", "gzip", "bzip2", "xz", "zstd", "cat", "cp", "base64", "openssl"}
_READERS |= {"gpg", "xxd", "head", "tail", "tee", "env", "printenv"}
_COPIERS = {"scp", "rsync", "sftp"}
_RAW = {"nc", "ncat", "netcat", "socat", "telnet", "croc", "wormhole"}
_HTTP = {"curl", "wget", "http", "https", "xh"}
_SENDERS = _COPIERS | _RAW | _HTTP | {"gh"}
# Options whose file is used to sign in, or is where the answer goes. It isn't sent.
_OWN_USE = {"--key", "--cert", "--cacert", "--capath", "-E", "-K", "-o", "--output", "-O"}
_OWN_USE |= {"--netrc-file", "--private-key", "--certificate", "--ca-certificate", "-b", "-c"}
_BODY = re.compile(r"-[sSfLkvgin#]*[dF]|--data[\w-]*|--form|--json|--post-data|--body-data")
_BODY_FILE = re.compile(
    r"-[sSfLkvgin#]*T.*|--upload-file.*|--post-file.*|--body-file.*"
    r"|(-[sSfLkvgin#]*[dF]|--(data[\w-]*|form|json)=?)?[\"']?([\w-]+=)?[@<].+"
)


def _sent_words(words: list[str], ssh: bool) -> list[str]:
    """The words of a command, without files it only uses to sign in or writes to."""
    own = _OWN_USE | {"-i", "-F"} if ssh else _OWN_USE
    pairs = zip(["", *words], words, strict=False)
    return [w for before, w in pairs if before not in own and not w.endswith((".pub", ".crt"))]


def _sends_secrets(command: str) -> str | None:
    """Credentials, or anything to a public file sharing site, leaving this computer: directly,
    through a pipe, or packed into a file first."""
    piped = False  # credentials are in the pipe
    packed: set[str] = set()  # files made from credentials
    asked = False  # the text before `$(` ends in the body of a request
    pieces = re.split(r"(\|\||&&|[|;&\n()`])", command)
    for part, sep in zip(pieces[::2], ["", *pieces[1::2]], strict=False):
        words = [w.strip("\"'$") for w in part.split(" #")[0].split()]
        if sep != "|":
            piped = False
        call = _called(words, _READERS | _SENDERS)
        inside = asked and sep in ("(", "`")
        asked = False
        if call is None:
            continue
        tool, args = call
        args = _sent_words(args, tool in _COPIERS)
        secret = any(_SECRET_FILE.search(w) for w in args)
        secret |= any(re.split(r"[/\\@]", w)[-1] in packed for w in args)
        if tool in _READERS:
            secret |= tool in ("env", "printenv") and not args
            if secret and inside:
                return "sends credentials to another computer"
            if secret or piped:
                piped = True
                files = (w for w in args if not w.startswith("-") and not _SECRET_FILE.search(w))
                packed |= {re.split(r"[/\\]", w)[-1].lstrip(">") for w in files} - {""}
            continue
        flags = [w for w in args if w.startswith("-")]
        asked = tool in _HTTP and bool(flags) and bool(_BODY.fullmatch(flags[-1].split("=")[0]))
        if tool in _COPIERS:
            sends = bool(
                re.match(r"[^/\\]{2,}:", next((w for w in args[::-1] if w[:1] != "-"), ""))
            )
        elif tool == "gh":
            sends = args[:2] == ["gist", "create"]
        elif tool in _RAW:
            sends = True
        else:
            sends = any(_BODY_FILE.fullmatch(w) for w in args)
        if sends and (secret or piped):
            return "sends credentials to another computer"
        if _SHARE_SITE.search(part) and (sends or any(_BODY.match(w) for w in flags)):
            return "puts a file or text on a public sharing site"
    return None


def changes_by_sdk(code: str) -> str | None:
    """What Python code does to AWS through boto3, judged by the methods it calls."""
    if "boto3" not in code:
        return None
    code = re.sub(r"(?m)^\s*#.*$", "", code)
    if _SDK_DELETE.search(code):
        return "deletes AWS resources from Python code"
    if m := _SDK_CHANGE.search(code):
        return f"changes AWS from Python code ({m.group(1)}), outside the reviewed code"
    return None


def python_scripts(command: str) -> list[str]:
    """The script files a command line hands to Python."""
    found = []
    for part in re.split(r"[|;&\n()`]", command):
        words = [w.strip("\"'") for w in part.split()]
        for i, w in enumerate(words):
            if re.fullmatch(r"(.*[/\\])?(python[\d.]*|py)(\.exe)?", w):
                # the first word that isn't an option; `-m` and `-c` run something else
                rest = words[i + 1 :]
                at = next((n for n, a in enumerate(rest) if not a.startswith("-")), len(rest))
                if rest[at:] and rest[at].endswith(".py") and not {"-m", "-c"} & set(rest[:at]):
                    found.append(rest[at])
                break
    return found


def _deletes_files(command: str) -> str | None:
    """`aws s3 sync --delete` up to a bucket, and deletes of Terraform state files. Read word by
    word: as one pattern this takes minutes on a long command."""
    before = ""
    for part in re.split(r"[|;&\n]", command):
        words = part.split(" #")[0].split()
        if "sync" in words and "--delete" in words and "--dryrun" not in words:
            # the target is a bucket when a word that isn't a flag comes before it
            args = words[words.index("sync") + 1 :]
            pairs = zip(args, args[1:], strict=False)
            if any(b.strip("\"'").startswith("s3://") and a[0] != "-" for a, b in pairs):
                return "deletes the objects in the bucket that aren't in the source"
        removes = "rm" in words and "--cached" not in words  # --cached: only out of git
        named = ".tfstate" in part or "xargs" in words and ".tfstate" in before
        if named and (removes or "find" in words and "-delete" in words):
            return "deletes Terraform state, so nothing manages those resources any more"
        before = part
    return None


# Nor is printing it, or writing it into a document: one plain echo and nothing after it.
_PRINTS = re.compile(
    r"\s*(echo|printf)\s[^|;&\n`$<>()]*(>>?\s*[\"']?[^\s|;&`$<>()]+\.(md|rst|txt)[\"']?\s*)?"
)


def destructive_command(command: str) -> str | None:
    """What `command` would do, if it destroys infrastructure or data, or opens access."""
    if _PRINTS.fullmatch(command):
        return None
    text = command.replace("\r\n", "\n")
    runs = "--pre" in text or "--hostname-bin" in text  # rg options that start a program
    if not runs and not _CURLY.search(text) and _INERT.fullmatch(text):
        return None
    command = re.sub(r"[\\`]\r?\n", " ", command)  # a line that continues on the next one
    if not _RUNS_TEXT.search(command):
        command = _SEARCH.sub(r"\1", command)
    for pattern, what in _COMMANDS:
        if re.search(pattern, command):
            return what
    # plan and apply chained in one command: nobody reads the plan in between
    if (m := _PLAN.search(command)) and _APPLY.search(command, m.end()):
        return "applies a plan in the same command that made it, before a human reviewed it"
    if _PYTHON.search(command) and (by_sdk := changes_by_sdk(command)):
        return by_sdk
    if _DROPS_DB.search(command) or _SQL_CLIENT.search(command) and _SQL_DELETE.search(command):
        return "deletes data from a database"
    if what_words := _by_words(command):
        return what_words
    if files := _deletes_files(command):
        return files
    for check in (
        _stops_protection,
        _sends_secrets,
        _changes_servers,
        _changes_aws,
        _changes_platform,
        _shared_tools,
        _changes_database,
    ):
        if what_changes := check(command):
            return what_changes
    for line in command.splitlines():
        if (m := _DECODE.search(line)) and (
            _INTO_SHELL.search(line, m.end()) or _SHELL_READS.search(line, 0, m.start())
        ):
            return "runs encoded text, so nobody can read what it does"
    return None
