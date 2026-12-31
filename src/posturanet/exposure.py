"""Exposure rules for the gate (FR-61): a change that newly opens access stops for a human.

Read-only, no contract needed. A change is BLOCK when it newly opens a port to the internet,
makes data public or grants broad IAM, until a human lists the address in
`contracts.allow_exposure` in `.posturanet.yml`, or the resource's own contract allows it.

It judges only the change in front of it, by comparing the resource before and after. What was
already open stays unreported, so this is change review, not a scan (AGENTS.md §1.4).

Not judged: TCP/UDP 80 and 443 open to the internet (a website needs them), and values known
only at apply. Holding every plan with a computed policy would stop most ordinary changes.
"""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, Any

from posturanet.destructive import CONFIG_FILE, NESTED_UNKNOWN, approved
from posturanet.iamfix.evaluate import as_list, conditional, covers, misread, principals, statements
from posturanet.iamfix.evaluate import tls_only as _tls_only
from posturanet.models import BehaviorContract
from posturanet.models.iam import IamContract
from posturanet.models.s3 import S3Contract
from posturanet.s3fix import FLAG_NAMES
from posturanet.synth.rule_resources import RULE_TYPES, rule_side
from posturanet.synth.sg_rules import Rule, is_internal, norm_proto, rules_from_state
from posturanet.validate.invariants import public_addresses

if TYPE_CHECKING:
    from posturanet.gate import ContractResult

GROUP_TYPES = ("aws_security_group", "aws_default_security_group")
BPA_TYPES = ("aws_s3_bucket_public_access_block", "aws_s3_account_public_access_block")
WEB_PORTS = (80, 443)
PUBLIC_ACLS = ("public-read", "public-read-write", "authenticated-read")
ADMIN_POLICY = re.compile(
    r"^arn:aws[a-z-]*:iam::aws:policy/(AdministratorAccess|PowerUserAccess|IAMFullAccess)$"
)
# Actions that let their holder gain any other permission when allowed on every resource.
ESCALATION = (
    "iam:AddUserToGroup",
    "iam:AttachGroupPolicy",
    "iam:AttachRolePolicy",
    "iam:AttachUserPolicy",
    "iam:CreateAccessKey",
    "iam:CreateLoginProfile",
    "iam:CreatePolicyVersion",
    "iam:PassRole",
    "iam:PutGroupPolicy",
    "iam:PutRolePolicy",
    "iam:PutUserPolicy",
    "iam:SetDefaultPolicyVersion",
    "iam:UpdateAssumeRolePolicy",
    "iam:UpdateLoginProfile",
    "sts:AssumeRole",
)
# Running code on any server or function gives the permissions it runs with.
RUNS_CODE = (
    "ecs:ExecuteCommand",
    "lambda:UpdateFunctionCode",
    "ssm:SendCommand",
    "ssm:StartSession",
)
# Reading every object or secret, or decrypting with every key, is a leak even though it grants
# nothing else.
READS_DATA = ("kms:Decrypt", "s3:GetObject", "secretsmanager:GetSecretValue")
# Deleting any of these anywhere in the account.
DELETES_DATA = (
    "dynamodb:DeleteTable",
    "ec2:TerminateInstances",
    "kms:ScheduleKeyDeletion",
    "logs:DeleteLogGroup",
    "rds:DeleteDBCluster",
    "rds:DeleteDBInstance",
    "s3:DeleteBucket",
    "s3:DeleteObject",
)
BROAD = (*ESCALATION, *RUNS_CODE, *READS_DATA, *DELETES_DATA)
# `*`, or an ARN that names no single resource: `arn:aws:s3:::*`, `arn:aws:iam::1234:role/*`.
# In an S3 ARN the part before the slash is a bucket's name, not a resource type.
_ANY_RESOURCE = re.compile(
    r"^(\*+|arn:[^:]*:[^:]*:[^:]*:[^:]*:\*[/*]*|arn:[^:]*:(?!s3:)[^:]*:[^:]*:[^:]*:[a-z-]+[/:]\*+)$"
)
# Condition keys that limit "everyone" to callers the owner names.
_SCOPING = {
    "aws:principalaccount",
    "aws:principalarn",
    "aws:principalorgid",
    "aws:principalorgpaths",
    "aws:sourceaccount",
    "aws:sourcearn",
    "aws:sourceorgid",
    "aws:sourceowner",
    "aws:sourcevpc",
    "aws:sourcevpce",
    "kms:calleraccount",
}
_GITHUB = "token.actions.githubusercontent.com"
# Claims in a GitHub Actions token that say whose repository is asking.
_GITHUB_CLAIMS = {
    "sub",
    "repository",
    "repository_id",
    "repository_owner",
    "repository_owner_id",
    "job_workflow_ref",
}
# Attributes that hold the ARN, or the account, of something this configuration owns.
_OWN = ("arn", "owner_id", "secret_arn", "resource_arn", "key_id", "queue_url")
_ACCOUNT = re.compile(r"(?<!\d)\d{12}(?!\d)")
_CLUSTER_ADMIN = re.compile(
    r"^arn:aws[a-z-]*:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy$"
)
SECRET_NAME = re.compile(
    r"(^|[/_.-])(password|passwd|secret|token|(api|private|access)[_-]?key|credentials?)$", re.I
)
# Arguments that limit `principal = "*"` on a permission resource.
_PRINCIPAL_LIMITS = (
    "condition",
    "organization_id",
    "principal_org_id",
    "source_account",
    "source_arn",
)
# A condition value that names no account: `arn:aws:cloudfront::*:distribution/*`.
_ANY_ACCOUNT = re.compile(r"^(\*|arn:[^:]*:[^:]*:[^:]*:(\*|:\*$))")
# Services that act for whichever AWS customer asks, so a permission has to name whose.
_ANY_CUSTOMER = ("cloudfront.amazonaws.com", "s3.amazonaws.com")
_AWS_NAME_SERVER = re.compile(r"ns-\d+\.awsdns-\d+\.(com|net|org|co\.uk)")
_HOST = re.compile(r"[a-z0-9-]+(\.[a-z0-9-]+)+")
# A policy here with `Principal: *` doesn't make anything public.
_NOT_PUBLIC = ("aws_vpc_endpoint", "aws_vpc_endpoint_policy")

AnyContract = BehaviorContract | S3Contract | IamContract
Found = tuple[list[str], list[str]]  # (problems, what can't be judged)


def judge_plan(
    changes: list[dict[str, Any]],
    allow: list[str],
    contracts: dict[str, AnyContract],
    accounts: set[str] | None = None,
) -> list[ContractResult]:
    """One result per resource the change would open up. `contracts` maps an address (of the
    resource, or of a separate rule on a contracted group) to the contract that covers it.
    `accounts`: the AWS accounts known to be this configuration's own."""
    from posturanet.gate import ContractResult, Violation

    deleted_buckets = {
        (rc["change"].get("before") or {}).get("bucket")
        for rc in changes
        if rc.get("type") == "aws_s3_bucket" and rc["change"].get("actions") == ["delete"]
    }
    opened = {
        str(rc.get("address")): _opened(rc, contracts.get(str(rc.get("address")))) for rc in changes
    }
    own = {a for rc in changes for v in _sides(rc) for a in _own_accounts(v)} | (accounts or set())
    own |= {
        a  # S3 only takes a replication role from the bucket's own account
        for rc in changes
        if rc.get("type") == "aws_s3_bucket_replication_configuration"
        for v in _sides(rc)
        for a in _ACCOUNT.findall(str(v.get("role")))
    }
    internet = _internet([r for rules in opened.values() for r in rules])
    results: list[ContractResult] = []
    for rc in sorted(changes, key=lambda r: str(r.get("address"))):
        address = str(rc.get("address"))
        if approved(address, allow):
            continue
        problems = _ports(opened[address], internet)
        unknowns = _unreadable(rc)
        identity = _identity(rc, contracts.get(address))
        policy, public = _resource_policy(rc), _public(rc, deleted_buckets)
        for more in (identity, policy, public, _other_accounts(rc, own)):
            problems += more[0]
            unknowns += more[1]
        if not problems and not unknowns:
            continue
        result = ContractResult(address, CONFIG_FILE, "UNKNOWN", subject="change")
        result.violations = [Violation(p) for p in problems]
        result.reasons = [*problems, *unknowns]
        result.rule = "exposure"
        if problems:
            result.status = "BLOCK"
            result.fix = (
                "narrow it, or if this is intended, a human adds "
                f"{address!r} to contracts.allow_exposure in {CONFIG_FILE} in the same PR"
            )
        results.append(result)
    return results


def _sides(rc: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    change = rc.get("change") or {}
    return change.get("before") or {}, change.get("after") or {}


# --- ingress from the internet


def _opened(rc: dict[str, Any], contract: AnyContract | None) -> list[Rule]:
    """Ingress from public addresses that the change adds, web ports aside."""
    if rc.get("type") in GROUP_TYPES:
        before, after = (rules_from_state(v.get("ingress") or []) for v in _sides(rc))
    elif rc.get("type") in RULE_TYPES:
        before, after = rule_side(rc, "before"), rule_side(rc, "after")
    else:
        return []
    known = [r for r in before if _public_source(r)]
    if isinstance(contract, BehaviorContract):  # the owner already confirmed these
        known += [Rule(a.cidr, a.port, a.port, norm_proto(a.proto)) for a in contract.must_allow]
    return [r for r in after if _public_source(r) and not any(_covers(k, r) for k in known)]


def _ports(opened: list[Rule], internet: set[Rule]) -> list[str]:
    out = []
    for r in opened:
        if r.net.num_addresses > _limit(r):
            out.append(f"the change opens {r.ports_label()} to {r.cidr}")
    split = [r for r in opened if r in internet and r.net.num_addresses <= _limit(r)]
    if split:
        out.append(
            f"the change opens {split[0].ports_label()} to {split[0].cidr}; added up, the "
            "change's rules open it to more public addresses than one /9"
        )
    return out


def _public_source(rule: Rule) -> bool:
    try:
        net = rule.net
    except ValueError:  # an expression, not an address
        return False
    if is_internal(net) or rule.proto in ("icmp", "icmpv6"):
        return False
    web = rule.from_port == rule.to_port and rule.from_port in WEB_PORTS
    return not (web and rule.proto in ("tcp", "udp"))


def _limit(rule: Rule) -> int:
    """The most public addresses a change may open one port to: an IPv4 /9, an IPv6 /17."""
    return int(2 ** (rule.net.max_prefixlen - (9 if rule.net.version == 4 else 17)))


def _internet(opened: list[Rule]) -> set[Rule]:
    """The rules that open a port to the internet at large, alone or with the change's others: a
    wide range split over many rules or resources looks narrow in each of them."""
    out = {r for r in opened if r.net.num_addresses > _limit(r)}
    for version in (4, 6):
        rules = sorted({r for r in opened if r.net.version == version} - out)
        if sum(r.net.num_addresses for r in rules) <= (_limit(rules[0]) if rules else 0):
            continue
        for port, proto in sorted({(r.from_port, r.proto) for r in rules}):
            here = [
                r
                for r in rules
                if r.proto == "-1" or r.proto == proto and r.from_port <= port <= r.to_port
            ]
            if public_addresses([r.net for r in here]) > _limit(here[0]):
                out.update(here)
    return out


def _covers(old: Rule, new: Rule) -> bool:
    if old.net.version != new.net.version or not new.net.subnet_of(old.net):  # type: ignore[arg-type]
        return False
    if old.proto == "-1":
        return True
    same = old.proto == new.proto
    return same and old.from_port <= new.from_port and new.to_port <= old.to_port


# --- broad IAM


def _doc(value: Any) -> dict[str, Any] | None:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except json.JSONDecodeError:
            return None
    return value if isinstance(value, dict) else None


def _identity_docs(values: dict[str, Any]) -> list[dict[str, Any] | None]:
    raw = [values.get("policy")]
    inline = values.get("inline_policy") or []  # blocks on a role, a string on a permission set
    raw += [p.get("policy") for p in inline] if isinstance(inline, list) else [inline]
    return [_doc(r) for r in raw]


def _unreadable(rc: dict[str, Any]) -> list[str]:
    """A policy with parts the rules would skip: finding nothing in it means nothing."""
    before, after = _sides(rc)
    others = ("assume_role_policy", "access_policies")
    docs = [d for d in [*_identity_docs(after), *(_doc(after.get(k)) for k in others)] if d]
    # `policy` also holds other documents, such as an ECR lifecycle policy
    iam = [d for d in docs if {str(k).lower() for k in d} & {"statement", "version"}]
    old = [*_identity_docs(before), *(_doc(before.get(k)) for k in others)]
    if any(misread(d) for d in iam if d not in old):
        return ["the change writes a policy with parts PosturaNet can't read; check it by hand"]
    return []


def _broad(values: dict[str, Any]) -> tuple[set[str], set[str]]:
    """(broad action patterns allowed on every resource, those allowed under a condition)."""
    plain: set[str] = set()
    under: set[str] = set()
    for doc in _identity_docs(values):
        for s in statements(doc):
            resources = as_list(s.get("Resource"))
            everywhere = "NotResource" in s or any(_ANY_RESOURCE.match(r) for r in resources)
            if s.get("Effect") != "Allow" or not everywhere:
                continue
            # everything but a few actions: as broad as `*`
            actions = ["*"] if "NotAction" in s else as_list(s.get("Action"))
            (under if conditional(s) else plain).update(a for a in actions if _is_broad(a))
    return plain, under


def _is_broad(action: str) -> bool:
    service, _, name = action.partition(":")
    if "*" in service or (name and not name.strip("*?")):
        return True  # `*`, `s3:*`
    return any(covers(action, e) for e in BROAD)


def _identity(rc: dict[str, Any], contract: AnyContract | None) -> Found:
    if not str(rc.get("type")).startswith(("aws_iam_", "aws_ssoadmin_")):
        return [], []
    before, after = _sides(rc)
    old, old_under = _broad(before)
    new, new_under = _broad(after)
    needed = {a.action.lower() for a in getattr(contract, "must_allow", []) if hasattr(a, "action")}
    problems = [
        f"the change allows {a} on every resource"
        for a in sorted(new)
        if a.lower() not in needed and not any(covers(o, a) for o in old)
    ]
    problems += [
        f"the change attaches {arn.rsplit('/', 1)[1]}"
        for arn in sorted(_attached(after) - _attached(before))
        if ADMIN_POLICY.match(arn)
    ]
    unknowns = [
        f"the change allows {a} on every resource under a condition PosturaNet doesn't evaluate"
        for a in sorted(new_under - new)
        if a.lower() not in needed and not any(covers(o, a) for o in old | old_under)
    ]
    return problems, unknowns


def _attached(values: dict[str, Any]) -> set[str]:
    one = [values.get("policy_arn"), values.get("managed_policy_arn")]
    return {str(a) for a in [*one, *as_list(values.get("managed_policy_arns"))] if a}


# --- data or roles open to everyone


def _everyone(values: dict[str, Any]) -> tuple[set[str], set[str]]:
    """(problems, unknowns) for resource policies and role trust that name everyone."""
    plain: set[str] = set()
    under: set[str] = set()
    for key, what in (
        ("policy", "its policy allows everyone"),
        ("access_policies", "its policy allows everyone"),  # OpenSearch
        ("assume_role_policy", "anyone can assume this role"),
    ):
        if key == "access_policies" and values.get("vpc_options"):
            continue  # only reachable from inside the VPC
        for s in statements(_doc(values.get(key))):
            if s.get("Effect") == "Allow" and _any_repo(s):
                plain.add("any GitHub repository can assume this role")
            who = principals(s)
            if s.get("Effect") == "Allow" and _service_reads(s) and not _scoped(s):
                reads = "its policy lets an AWS service read the objects for any AWS customer"
                if conditional(s) and not _tls_only(s):
                    under.add(f"{reads} under a condition PosturaNet doesn't evaluate")
                else:
                    plain.add(f"{reads}; add aws:SourceArn or aws:SourceAccount")
            if s.get("Effect") != "Allow" or not (who is None or "*" in who):
                continue
            if not conditional(s) or _tls_only(s):
                plain.add(what)
            elif not _scoped(s):
                under.add(f"{what} under a condition PosturaNet doesn't evaluate")
    return plain, under


def _service_reads(st: dict[str, Any]) -> bool:
    """Does the statement let an AWS service read a bucket's objects?"""
    p = st.get("Principal")
    if not (isinstance(p, dict) and p.get("Service")):
        return False
    return any(covers(a, "s3:GetObject") for a in as_list(st.get("Action")))


def _any_repo(st: dict[str, Any]) -> bool:
    """Does the statement trust GitHub Actions without naming whose repositories?"""
    p = st.get("Principal")
    issuers = as_list(p.get("Federated")) if isinstance(p, dict) else []
    if not any(i.endswith(_GITHUB) for i in issuers):
        return False
    operators = st.get("Condition")
    for op, keys in operators.items() if isinstance(operators, dict) else []:
        if not isinstance(keys, dict) or re.search(r"Not|IfExists|Null", str(op)):
            continue
        for key, value in keys.items():
            claim = str(key).lower().removeprefix(f"{_GITHUB}:")
            # the owner is the part before the slash: `repo:acme/*` names one, `repo:*` doesn't
            owners = [v.removeprefix("repo:").split("/")[0] for v in as_list(value)]
            if (
                claim in _GITHUB_CLAIMS
                and owners
                and not any(re.search(r"[*?]", o) for o in owners)
            ):
                return False
    return True


def _scoped(st: dict[str, Any]) -> bool:
    operators = st.get("Condition")
    if not isinstance(operators, dict):
        return False
    return any(
        str(key).lower() in _SCOPING and not any(_ANY_ACCOUNT.match(v) for v in as_list(value))
        for op, keys in operators.items()
        if isinstance(keys, dict)
        # a negated or optional match lets callers through that the key was meant to stop
        and not re.search(r"Not|IfExists|Null", str(op))
        for key, value in keys.items()
    )


def _resource_policy(rc: dict[str, Any]) -> Found:
    if rc.get("type") in _NOT_PUBLIC:
        return [], []
    (old, old_under), (new, new_under) = (_everyone(v) for v in _sides(rc))
    return (
        [f"after the change, {p}" for p in sorted(new - old)],
        [f"after the change, {u}" for u in sorted(new_under - old_under)] if not old else [],
    )


# Sharing these gives an account data or more access. Topics and queues are shared routinely.
_SENSITIVE = ("aws_iam_role", "aws_kms_key", "aws_s3_bucket", "aws_secretsmanager_secret")
# AWS's own accounts that write load balancer logs to a bucket, one per region.
_LOAD_BALANCER_LOGS = frozenset(
    [
        "009996457667",
        "027434742980",
        "033677994240",
        "037604701340",
        "048591011584",
        "054676820928",
        "076674570225",
        "098369216593",
        "114774131450",
        "127311923021",
        "156460612806",
        "190560391635",
        "383597477331",
        "507241528517",
        "582318560864",
        "589379963580",
        "600734575887",
        "635631232127",
        "638102146993",
        "652711504416",
        "718504428378",
        "754344448648",
        "783225319266",
        "797873946194",
        "897822967062",
        "985666609251",
    ]
)


def _own_accounts(values: dict[str, Any]) -> set[str]:
    return {a for k in _OWN for a in _ACCOUNT.findall(str(values.get(k) or ""))}


def _key_owner(values: dict[str, Any]) -> set[str]:
    """The accounts a key policy gives full control. AWS wants the key's own account to keep it,
    so when a new key names one account only, that is most likely the owner."""
    return {
        a
        for s in statements(_doc(values.get("policy")))
        if s.get("Effect") == "Allow" and "kms:*" in as_list(s.get("Action"))
        for p in principals(s) or []
        if p.endswith(":root")
        for a in _ACCOUNT.findall(p)
    }


def plan_accounts(plan: dict[str, Any]) -> set[str]:
    """The accounts the rest of a plan shows to be its own: the ARNs of what it manages, and
    `aws_caller_identity`. Other data sources may read another account's resources."""
    found: set[str] = set()
    for rc in plan.get("resource_changes") or []:
        if rc.get("mode") != "data":
            found |= {a for v in _sides(rc) for a in _own_accounts(v)}
    prior = (plan.get("prior_state") or {}).get("values") or {}
    modules = [prior.get("root_module") or {}]
    while modules:
        module = modules.pop()
        modules += module.get("child_modules") or []
        for r in module.get("resources") or []:
            values = r.get("values") or {}
            if r.get("mode") != "data":
                found |= _own_accounts(values)
            elif r.get("type") == "aws_caller_identity":
                found |= set(_ACCOUNT.findall(str(values.get("account_id"))))
    return found


def _trusted(values: dict[str, Any]) -> set[str]:
    """The accounts a resource policy or role trust lets in, unless a condition limits who."""
    found: set[str] = set()
    for key in ("policy", "access_policies", "assume_role_policy"):
        for s in statements(_doc(values.get(key))):
            external_id = "sts:externalid" in json.dumps(s.get("Condition")).lower()
            if s.get("Effect") == "Allow" and not _scoped(s) and not external_id:
                found |= {a for p in principals(s) or [] for a in _ACCOUNT.findall(p)}
    return found


def _blocks(values: Any, *path: str) -> list[dict[str, Any]]:
    """The nested blocks at `path`."""
    found = [values]
    for name in path:
        found = [
            b
            for v in found
            if isinstance(v, dict)
            for b in v.get(name) or []
            if isinstance(b, dict)
        ]
    return found


def _receivers(kind: str, values: dict[str, Any]) -> set[tuple[str, str]]:
    """(what the resource does, the AWS account that gets a copy of the data)."""
    out: list[tuple[str, Any]] = []
    if kind == "aws_s3_bucket_replication_configuration":
        rules = [r for r in _blocks(values, "rule") if r.get("status") != "Disabled"]
        to = [d for r in rules for d in _blocks(r, "destination")]
        out += [("copies the bucket's objects to", d.get("account")) for d in to]
    elif kind == "aws_s3_bucket":  # AWS provider 3 and older
        to = _blocks(values, "replication_configuration", "rules", "destination")
        out += [("copies the bucket's objects to", d.get("account_id")) for d in to]
    elif kind == "aws_snapshot_create_volume_permission":
        out.append(("shares the snapshot with", values.get("account_id")))
    elif kind in ("aws_db_snapshot", "aws_db_cluster_snapshot"):
        shared = as_list(values.get("shared_accounts"))
        out += [("shares the snapshot with", a) for a in shared]
    elif kind == "aws_backup_plan":
        copies = _blocks(values, "rule", "copy_action")
        out += [("copies backups to", c.get("destination_vault_arn")) for c in copies]
    return {(what, a) for what, to_ in out for a in _ACCOUNT.findall(str(to_ or ""))}


def _other_accounts(rc: dict[str, Any], own: set[str]) -> Found:
    """Access or data newly given to an AWS account that isn't this configuration's. When nothing
    shows which account is its own, a person has to say."""
    before, after = _sides(rc)
    kind = str(rc.get("type"))
    sent = sorted(x for x in _receivers(kind, after) - _receivers(kind, before) if x[1] not in own)
    if sent and own:
        return [f"the change {what} another AWS account ({a})" for what, a in sent], []
    if sent:
        return [], [
            f"the change {what} AWS account {a}; check that it is yours" for what, a in sent
        ]
    let_in: set[str] = set()
    if str(rc.get("type")).startswith(_SENSITIVE):
        let_in = _trusted(after) - _trusted(before) - own
        if str(rc.get("type")).startswith("aws_s3_bucket"):
            let_in -= _LOAD_BALANCER_LOGS
    if not own and not before and _key_owner(after) == let_in:
        let_in = set()
    if let_in and not own:
        return [], [
            f"the change lets AWS account {a} in; check that it is yours" for a in sorted(let_in)
        ]
    problems = [f"the change lets another AWS account in ({a})" for a in sorted(let_in)]
    if rc.get("type") != "aws_cloudwatch_log_subscription_filter":
        return problems, []
    arn = str(after.get("destination_arn"))
    # a CloudWatch Logs destination exists to receive another account's logs
    if ":destination:" not in arn or arn == before.get("destination_arn"):
        return problems, []
    account = next(iter(_ACCOUNT.findall(arn)), "")
    if not account or account in own:
        return problems, []
    if own:
        return [*problems, f"the change sends logs to another AWS account ({account})"], []
    return problems, [f"the change sends logs to AWS account {account}; check that it is yours"]


def _hides_findings(values: dict[str, Any]) -> bool:
    """A GuardDuty filter that archives by severity alone, with no upper limit."""
    criteria = [c for f in values.get("finding_criteria") or [] for c in f.get("criterion") or []]
    upper = ("less_than", "less_than_or_equal", "equals", "not_equals")
    return (
        values.get("action") == "ARCHIVE"
        and bool(criteria)
        and all(
            c.get("field") == "severity"
            and not c.get(NESTED_UNKNOWN)
            and not any(c.get(k) for k in upper)
            for c in criteria
        )
    )


def _plain_secret(values: dict[str, Any]) -> bool:
    """A parameter named like a secret, kept unencrypted. A path or an ARN only points to one."""
    value = values.get("value") or values.get("insecure_value")
    return (
        values.get("type") in ("String", "StringList")
        and bool(SECRET_NAME.search(str(values.get("name"))))
        and not str(value or "").startswith(("arn:", "/"))
    )


def _open_settings(rc: dict[str, Any], values: dict[str, Any], unknown: dict[str, Any]) -> set[str]:
    found = set()
    if values.get("publicly_accessible") is True:
        found.add("the change makes it publicly accessible")
    if values.get("acl") in PUBLIC_ACLS:
        found.add(f"the change sets the {values['acl']} ACL")
    if rc.get("type") == "aws_ami_launch_permission" and values.get("group") == "all":
        found.add("the change shares the machine image with everyone")
    if values.get("principal") == "*" and not any(
        values.get(k) or unknown.get(k) for k in _PRINCIPAL_LIMITS
    ):
        found.add("the change lets everyone use it (principal *)")
    if (
        rc.get("type") == "aws_lambda_permission"
        and values.get("principal") in _ANY_CUSTOMER
        and not any(values.get(k) or unknown.get(k) for k in _PRINCIPAL_LIMITS)
    ):
        found.add(
            f"the change lets any AWS customer call the function through {values['principal']}; "
            "add source_arn or source_account"
        )
    shared = values.get("permissions") if rc.get("type") == "aws_ssm_document" else None
    if isinstance(shared, dict) and "all" in str(shared.get("account_ids")).lower().split(","):
        found.add("the change shares the SSM document with every AWS account")
    if values.get("project_visibility") == "PUBLIC_READ":
        found.add("the change makes the build logs and artifacts public")
    found |= {
        f"the change hands the domain to name server {host}, outside Route 53; whoever runs it "
        "controls the domain"
        for host in _name_servers(rc, values)
        if _HOST.fullmatch(host) and not _AWS_NAME_SERVER.fullmatch(host)
    }
    if rc.get("type") == "aws_lambda_function_url" and values.get("authorization_type") == "NONE":
        found.add("the change lets anyone on the internet call the function (no sign-in)")
    if rc.get("type") == "aws_eks_access_policy_association":
        scopes = [s.get("type") for s in values.get("access_scope") or []]
        if _CLUSTER_ADMIN.match(str(values.get("policy_arn"))) and scopes != ["namespace"]:
            found.add("the change gives full control of the Kubernetes cluster (cluster admin)")
    if rc.get("type") == "aws_guardduty_filter" and _hides_findings(values):
        found.add("the change hides GuardDuty findings, the most severe included")
    if rc.get("type") == "aws_ssm_parameter" and _plain_secret(values):
        found.add("the change stores a secret as plain text; use type SecureString")
    if _open_api(rc, values):
        found.add("the change lets anyone call this API without signing in")
    if values.get("allow_unauthenticated_identities") is True:
        found.add("the change gives AWS credentials to guests who haven't signed in")
    if _admin_acl(rc, values):
        found.add("the change lets the internet reach SSH or RDP through a network ACL")
    everyone = as_list(values.get("shared_accounts"))
    if rc.get("type") == "aws_snapshot_create_volume_permission":
        everyone = [*everyone, str(values.get("account_id"))]
    if "all" in everyone:
        found.add("the change shares the snapshot with everyone")
    if rc.get("type") in BPA_TYPES and values:
        found |= {
            f"the change leaves {flag} off, so public access can come back"
            for flag in FLAG_NAMES
            if values.get(flag) is not True and not unknown.get(flag)
        }
    return found


def _name_servers(rc: dict[str, Any], values: dict[str, Any]) -> list[str]:
    names: list[Any] = []
    if rc.get("type") == "aws_route53_record" and values.get("type") == "NS":
        names = as_list(values.get("records"))
    elif rc.get("type") == "aws_route53domains_registered_domain":
        names = [s.get("name") for s in _blocks(values, "name_server")]
    return [str(n).lower().rstrip(".") for n in names]


def _open_api(rc: dict[str, Any], values: dict[str, Any]) -> bool:
    # browsers send OPTIONS without credentials, so it can't ask for a sign-in
    if rc.get("type") == "aws_api_gateway_method":
        public = (
            values.get("authorization") == "NONE" and values.get("api_key_required") is not True
        )
        return public and values.get("http_method") != "OPTIONS"
    if rc.get("type") == "aws_apigatewayv2_route":
        preflight = str(values.get("route_key")).startswith("OPTIONS ")
        return values.get("authorization_type") == "NONE" and not preflight
    return False


def _admin_acl(rc: dict[str, Any], values: dict[str, Any]) -> bool:
    """Does a network ACL allow SSH or RDP from the internet? Rules for every protocol and the
    high ports for return traffic are normal in a network ACL, so those aren't judged."""
    if rc.get("type") == "aws_network_acl_rule":
        entries = [] if values.get("egress") is True else [values]
    elif rc.get("type") in ("aws_network_acl", "aws_default_network_acl"):
        entries = values.get("ingress") or []
    else:
        return False
    for e in entries:
        cidr = e.get("cidr_block") or e.get("ipv6_cidr_block")
        first, last = e.get("from_port"), e.get("to_port")
        if (e.get("rule_action") or e.get("action")) != "allow" or not cidr:
            continue
        if str(e.get("protocol")).lower() not in ("tcp", "6"):
            continue
        if not isinstance(first, int) or not isinstance(last, int):
            continue
        rule = Rule(str(cidr), first, last, "tcp")
        admin = first <= 22 <= last or first == last == 3389
        if admin and _public_source(rule) and _internet([rule]):
            return True
    return False


def _open_cluster(values: dict[str, Any], unknown: dict[str, Any]) -> bool | None:
    """Can the whole internet reach the EKS API? None when the change doesn't show it."""
    blocks = values.get("vpc_config") or []
    if not blocks or blocks[0].get("endpoint_public_access") is False:
        return False
    later = unknown.get("vpc_config")
    hidden = set(blocks[0].get(NESTED_UNKNOWN) or [])
    hidden |= {k for k, v in later[0].items() if v} if isinstance(later, list) and later else set()
    if hidden & {"endpoint_public_access", "public_access_cidrs"}:
        return None
    # both default to open: a public endpoint, for every address
    cidrs = blocks[0].get("public_access_cidrs") or ["0.0.0.0/0"]
    try:
        return bool(_internet([Rule(c, 443, 443, "tcp") for c in cidrs]))
    except ValueError:
        return None


def _public(rc: dict[str, Any], deleted_buckets: set[Any]) -> Found:
    before, after = _sides(rc)
    unknown = (rc.get("change") or {}).get("after_unknown") or {}
    new = _open_settings(rc, after, unknown) - _open_settings(rc, before, {})
    gone = rc.get("type") in BPA_TYPES and before and not after
    if gone and not (before.get("bucket") and before["bucket"] in deleted_buckets):
        new.add("the change deletes this public access block, so public access can come back")
    unknowns = []
    if rc.get("type") == "aws_eks_cluster":
        was, now = _open_cluster(before, {}), _open_cluster(after, unknown)
        if now and not was:
            new.add("the change opens the cluster's API to the internet")
        elif now is None and was is False:
            unknowns.append(
                "the change makes the cluster's API public, and doesn't show for which addresses; "
                "without public_access_cidrs, AWS allows all of them"
            )
    return sorted(new), unknowns
