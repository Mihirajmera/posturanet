"""Check a change to a contracted IAM policy (contract kind `iam`, FR-51, check_change).

BLOCK when the changed policy stops allowing a `must_allow` action, brings back a
`must_remove` wildcard, or is deleted. UNKNOWN when the policy can't be read as literals, or
when the only statements that would allow an action carry conditions PosturaNet doesn't
evaluate. Resources and condition keys are outside the model scope.
"""

from __future__ import annotations

from typing import Any

from posturanet.iamfix.evaluate import as_list, conditional, covers, statements
from posturanet.models.iam import IamContract


def judge(contract: IamContract, doc: dict[str, Any]) -> tuple[list[str], list[str], list[str]]:
    """(violations, unknowns, needles): needles locate each violation in the contract file."""
    draft = "" if contract.status == "approved" else " (draft contract)"
    sts = statements(doc)
    allows = [s for s in sts if s.get("Effect") == "Allow"]
    denies = [s for s in sts if s.get("Effect") == "Deny"]
    violations: list[str] = []
    needles: list[str] = []
    unknowns: list[str] = []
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
    return violations, sorted(dict.fromkeys(unknowns)), needles


def judge_extra(contract: IamContract, doc: dict[str, Any]) -> tuple[list[str], list[str]]:
    """(violations, unknowns) for another policy on a contracted principal. It can bring back a
    removed wildcard or deny a needed action; it can't take away what the contracted one allows."""
    sts = statements(doc)
    allows = [s for s in sts if s.get("Effect") == "Allow"]
    violations: list[str] = []
    unknowns: list[str] = []
    if any("NotAction" in s for s in sts):
        unknowns.append("uses NotAction; PosturaNet can't judge it")
    _wildcards_back(contract, allows, violations, [])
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


def _who(owner: str | None) -> str:
    return f" ({owner})" if owner else ""
