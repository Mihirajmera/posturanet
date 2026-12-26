"""Check a change to a contracted IAM policy (contract kind `iam`, FR-51, check_change).

BLOCK when the changed policy stops allowing a `must_allow` action, brings back a
`must_remove` wildcard, or is deleted. UNKNOWN when the policy can't be read as literals, or
when the only statements that would allow an action carry conditions PosturaNet doesn't
evaluate. Resources and condition keys are outside the model scope.
"""

from __future__ import annotations

import re
from typing import Any

from posturanet.iamfix.evaluate import as_list, conditional, covers, misread, statements
from posturanet.models.iam import IamContract

MISREAD = "the policy has parts PosturaNet can't read; check it by hand"
# Any one of these lets a principal give itself any other permission, a removed wildcard included.
_SELF_GRANT = (
    "iam:AddUserToGroup",
    "iam:AttachGroupPolicy",
    "iam:AttachRolePolicy",
    "iam:AttachUserPolicy",
    "iam:CreatePolicyVersion",
    "iam:PutGroupPolicy",
    "iam:PutRolePolicy",
    "iam:PutUserPolicy",
    "iam:SetDefaultPolicyVersion",
)
_VERBS = ("Get", "List", "Put", "Delete")


def judge(
    contract: IamContract, doc: dict[str, Any], before: dict[str, Any] | None = None
) -> tuple[list[str], list[str], list[str]]:
    """(violations, unknowns, needles): needles locate each violation in the contract file.
    `before` is the current policy when a plan has it: what it already grants isn't new."""
    draft = "" if contract.status == "approved" else " (draft contract)"
    sts = statements(doc)
    allows = [s for s in sts if s.get("Effect") == "Allow"]
    denies = [s for s in sts if s.get("Effect") == "Deny"]
    violations: list[str] = []
    needles: list[str] = []
    unknowns: list[str] = [MISREAD] if misread(doc) else []
    if any("NotAction" in s for s in allows):
        unknowns.append("an Allow statement uses NotAction; PosturaNet can't judge it")

    if any("NotAction" in s for s in denies):
        unknowns.append("a Deny statement uses NotAction; PosturaNet can't judge it")

    for item in contract.must_allow:
        a = item.action
        denied = [s for s in denies if any(covers(p, a) for p in as_list(s.get("Action")))]
        if any(not conditional(s) and "*" in as_list(s.get("Resource")) for s in denied):
            violations.append(f"breaks must_allow: {a} is denied{_who(item.owner)}{draft}")
            needles.append(a)
            continue
        granting = [s for s in allows if any(covers(p, a) for p in as_list(s.get("Action")))]
        if not granting:
            who = _who(item.owner)
            violations.append(f"breaks must_allow: {a} is no longer allowed{who}{draft}")
            needles.append(a)
        elif all(conditional(s) for s in granting):
            unknowns.append(f"{a} is allowed only under conditions PosturaNet doesn't evaluate")
        elif denied:
            unknowns.append(
                f"{a} is denied for some resources or conditions PosturaNet doesn't evaluate"
            )

    _wildcards_back(contract, allows, violations, needles)
    unknowns += _nearly_back(contract, allows, statements(before))
    return violations, sorted(dict.fromkeys(unknowns)), needles


def judge_extra(contract: IamContract, doc: dict[str, Any]) -> tuple[list[str], list[str]]:
    """(violations, unknowns) for another policy on a contracted principal. It can bring back a
    removed wildcard or deny a needed action; it can't take away what the contracted one allows."""
    sts = statements(doc)
    allows = [s for s in sts if s.get("Effect") == "Allow"]
    violations: list[str] = []
    unknowns: list[str] = [MISREAD] if misread(doc) else []
    if any("NotAction" in s for s in sts):
        unknowns.append("uses NotAction; PosturaNet can't judge it")
    _wildcards_back(contract, allows, violations, [])
    unknowns += _nearly_back(contract, allows, [])
    draft = "" if contract.status == "approved" else " (draft contract)"
    for item in contract.must_allow:
        denied = [
            s
            for s in sts
            if s.get("Effect") == "Deny"
            and any(covers(p, item.action) for p in as_list(s.get("Action")))
        ]
        if any(not conditional(s) and "*" in as_list(s.get("Resource")) for s in denied):
            violations.append(f"breaks must_allow: {item.action} is denied{draft}")
        elif denied:
            unknowns.append(f"denies {item.action} for some resources or conditions")
    return violations, unknowns


def _wildcards_back(
    contract: IamContract, allows: list[dict[str, Any]], violations: list[str], needles: list[str]
) -> None:
    draft = "" if contract.status == "approved" else " (draft contract)"
    for wildcard in contract.must_remove:
        back = [
            p
            for s in allows
            for p in as_list(s.get("Action"))
            # any spelling that grants at least the wildcard: `s3:**`, `s?:*`, `*:*`, `*`
            if covers(p, wildcard)
        ]
        if back:
            violations.append(f"breaks must_remove: {back[0]} is allowed again{draft}")
            needles.append(wildcard)


def _nearly_back(
    contract: IamContract, allows: list[dict[str, Any]], before: list[dict[str, Any]]
) -> list[str]:
    """New grants that undo a removed wildcard without spelling it: patterns that together reach
    about as much, or actions that let the principal grant itself anything."""
    old = [p for s in before if s.get("Effect") == "Allow" for p in as_list(s.get("Action"))]
    patterns = [p for s in allows for p in as_list(s.get("Action"))]
    new = [p for p in patterns if p not in old]
    out: list[str] = []
    for wildcard in contract.must_remove:
        service, _, rest = wildcard.partition(":")
        if rest.strip("*") or any(covers(p, wildcard) for p in patterns):
            continue  # not a whole service, or already reported as back
        wild = [p for p in patterns if "*" in p or "?" in p]
        wide = [p for p in wild if p in new and _wide(p, service or "*")]
        verbs = all(any(covers(p, f"{service}:{v}*") for p in wild) for v in _VERBS)
        if wide or verbs and any(p in new for p in wild):
            shown = ", ".join((wide or wild)[:4])
            out.append(f"{shown} may allow about as much as {wildcard}, which the fix removed")
    kept = {i.action.lower() for i in contract.must_allow}
    if contract.must_remove:
        for action in _SELF_GRANT:
            by = [p for p in new if covers(p, action)]
            if by and action.lower() not in kept and not any(covers(p, action) for p in old):
                out.append(f"{by[0]} lets this principal give itself other permissions ({action})")
                break
    return out


def _wide(pattern: str, service: str) -> bool:
    """A wildcard after at most one letter: in the service name (if the whole of AWS was removed)
    or in the action (`s3:*t*`, `s3:g*`)."""
    head, _, action = pattern.partition(":")
    if service == "*":
        return "*" in head or "?" in head
    return covers(head, service) and bool(re.match(r".?[*?]", action))


def _who(owner: str | None) -> str:
    return f" ({owner})" if owner else ""
