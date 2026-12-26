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

from posturanet.destructive import CONFIG_FILE, approved
from posturanet.iamfix.evaluate import as_list, conditional, covers, principals, statements
from posturanet.iamfix.evaluate import tls_only as _tls_only
from posturanet.models import BehaviorContract
from posturanet.models.iam import IamContract
from posturanet.models.s3 import S3Contract
from posturanet.s3fix import FLAG_NAMES
from posturanet.synth.rule_resources import RULE_TYPES, rule_side
from posturanet.synth.sg_rules import Rule, is_internal, norm_proto, rules_from_state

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
# A policy here with `Principal: *` doesn't make anything public.
_NOT_PUBLIC = ("aws_vpc_endpoint", "aws_vpc_endpoint_policy")

AnyContract = BehaviorContract | S3Contract | IamContract
Found = tuple[list[str], list[str]]  # (problems, what can't be judged)


def judge_plan(
    changes: list[dict[str, Any]], allow: list[str], contracts: dict[str, AnyContract]
) -> list[ContractResult]:
    """One result per resource the change would open up. `contracts` maps an address (of the
    resource, or of a separate rule on a contracted group) to the contract that covers it."""
    from posturanet.gate import ContractResult, Violation

    deleted_buckets = {
        (rc["change"].get("before") or {}).get("bucket")
        for rc in changes
        if rc.get("type") == "aws_s3_bucket" and rc["change"].get("actions") == ["delete"]
    }
    results: list[ContractResult] = []
    for rc in sorted(changes, key=lambda r: str(r.get("address"))):
        address = str(rc.get("address"))
        if approved(address, allow):
            continue
        contract = contracts.get(address)
        problems, unknowns = _ingress(rc, contract)
        for more in (_identity(rc, contract), _resource_policy(rc), _public(rc, deleted_buckets)):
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


def _ingress(rc: dict[str, Any], contract: AnyContract | None) -> Found:
    if rc.get("type") in GROUP_TYPES:
        before, after = (rules_from_state(v.get("ingress") or []) for v in _sides(rc))
    elif rc.get("type") in RULE_TYPES:
        before, after = rule_side(rc, "before"), rule_side(rc, "after")
    else:
        return [], []
    known = [r for r in before if _wide(r)]
    if isinstance(contract, BehaviorContract):  # the owner already confirmed these
        known += [Rule(a.cidr, a.port, a.port, norm_proto(a.proto)) for a in contract.must_allow]
    opened = [r for r in after if _wide(r) and not any(_covers(k, r) for k in known)]
    return [f"the change opens {r.ports_label()} to {r.cidr}" for r in opened], []


def _wide(rule: Rule) -> bool:
    """Open to the internet at large, on something other than a web port."""
    try:
        net = rule.net
    except ValueError:  # an expression, not an address
        return False
    # shortcut: a range narrower than this passes, revisit if agents split the internet finer
    if net.prefixlen > (8 if net.version == 4 else 16) or is_internal(net):
        return False
    if rule.proto in ("icmp", "icmpv6"):
        return False
    web = rule.from_port == rule.to_port and rule.from_port in WEB_PORTS
    return not (web and rule.proto in ("tcp", "udp"))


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
    return any(covers(action, e) for e in ESCALATION)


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
        ("assume_role_policy", "anyone can assume this role"),
    ):
        for s in statements(_doc(values.get(key))):
            who = principals(s)
            if s.get("Effect") != "Allow" or not (who is None or "*" in who):
                continue
            if not conditional(s) or _tls_only(s):
                plain.add(what)
            elif not _scoped(s):
                under.add(f"{what} under a condition PosturaNet doesn't evaluate")
    return plain, under


def _scoped(st: dict[str, Any]) -> bool:
    operators = st.get("Condition")
    if not isinstance(operators, dict):
        return False
    return any(
        str(key).lower() in _SCOPING and "*" not in as_list(value)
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


def _open_settings(rc: dict[str, Any], values: dict[str, Any], unknown: dict[str, Any]) -> set[str]:
    found = set()
    if values.get("publicly_accessible") is True:
        found.add("the change makes it publicly accessible")
    if values.get("acl") in PUBLIC_ACLS:
        found.add(f"the change sets the {values['acl']} ACL")
    if rc.get("type") == "aws_ami_launch_permission" and values.get("group") == "all":
        found.add("the change shares the machine image with everyone")
    if "all" in as_list(values.get("shared_accounts")):
        found.add("the change shares the snapshot with everyone")
    if rc.get("type") in BPA_TYPES and values:
        found |= {
            f"the change leaves {flag} off, so public access can come back"
            for flag in FLAG_NAMES
            if values.get(flag) is not True and not unknown.get(flag)
        }
    return found


def _public(rc: dict[str, Any], deleted_buckets: set[Any]) -> Found:
    before, after = _sides(rc)
    unknown = (rc.get("change") or {}).get("after_unknown") or {}
    new = _open_settings(rc, after, unknown) - _open_settings(rc, before, {})
    gone = rc.get("type") in BPA_TYPES and before and not after
    if gone and not (before.get("bucket") and before["bucket"] in deleted_buckets):
        new.add("the change deletes this public access block, so public access can come back")
    return sorted(new), []
