"""Plan-scope gate (FR-23, architecture doc 9).

The plan may change only the target, and only in place (or, for a fix that adds a resource,
only create the target). Anything else fails the run.
"""

from __future__ import annotations

from typing import Any, Literal

from posturanet.models import Check, CheckResult
from posturanet.synth.sg_rules import Rule, rules_from_state


def resource_change(plan: dict[str, Any], address: str) -> dict[str, Any] | None:
    for rc in plan.get("resource_changes", []):
        if isinstance(rc, dict) and rc.get("address") == address:
            return dict(rc)
    return None


def check_scope(
    plan: dict[str, Any], target: str, *, expect: Literal["update", "create"] = "update"
) -> Check:
    others: list[str] = []
    target_actions: list[str] | None = None
    for rc in plan.get("resource_changes", []):
        actions = list(rc.get("change", {}).get("actions", []))
        if actions in (["no-op"], ["read"]):
            continue
        if rc.get("address") == target:
            target_actions = actions
        else:
            others.append(f"{rc.get('address')} ({'/'.join(actions)})")

    if others:
        return Check(
            id="plan_scope",
            required=True,
            result=CheckResult.FAIL,
            detail="plan also changes " + ", ".join(sorted(others)),
        )
    if target_actions is None:
        return Check(
            id="plan_scope",
            required=True,
            result=CheckResult.FAIL,
            detail="plan does not change the target",
        )
    if target_actions != [expect]:
        want = "updated in place" if expect == "update" else "created"
        return Check(
            id="plan_scope",
            required=True,
            result=CheckResult.FAIL,
            detail=f"target would be {'/'.join(target_actions)}, not {want}",
        )
    counts = "1 to change, 0 to add" if expect == "update" else "0 to change, 1 to add"
    return Check(
        id="plan_scope",
        required=True,
        result=CheckResult.PASS,
        detail=f"{counts}, 0 to destroy; only the target",
    )


_RULE_ACTIONS = {
    "edit": (["update"], ["delete", "create"], ["create", "delete"]),
    "create": (["create"],),
    "delete": (["delete"],),
}


def check_rule_scope(plan: dict[str, Any], expected: dict[str, str]) -> Check:
    """For a group whose rules are separate resources: exactly the expected rule resources
    change, each in the expected way. The group itself doesn't."""
    left = dict(expected)
    bad: list[str] = []
    for rc in plan.get("resource_changes", []):
        actions = list(rc.get("change", {}).get("actions", []))
        if actions in (["no-op"], ["read"]):
            continue
        want = left.pop(str(rc.get("address")), None)
        if want is None or actions not in _RULE_ACTIONS[want]:
            bad.append(f"{rc.get('address')} ({'/'.join(actions)})")
    if bad or left:
        detail = (
            "plan also changes " + ", ".join(sorted(bad))
            if bad
            else "plan does not change " + ", ".join(sorted(left))
        )
        return Check(id="plan_scope", required=True, result=CheckResult.FAIL, detail=detail)
    n = {k: sum(v == k for v in expected.values()) for k in _RULE_ACTIONS}
    return Check(
        id="plan_scope",
        required=True,
        result=CheckResult.PASS,
        detail=f"{n['edit']} rules to change, {n['create']} to add, {n['delete']} to remove; "
        "only this group's rules",
    )


def planned_rules(rc: dict[str, Any], key: str = "after") -> list[Rule] | None:
    """Ingress rules from a plan change (`before` or `after`); None if unknown at plan time."""
    change = rc.get("change", {})
    if key == "after" and (change.get("after_unknown") or {}).get("ingress"):
        return None
    values = change.get(key) or {}
    ingress = values.get("ingress")
    if not isinstance(ingress, list):
        return None
    return rules_from_state(ingress)
