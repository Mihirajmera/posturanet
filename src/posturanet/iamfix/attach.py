"""Policies attached beside a contracted one (contract kind `iam`, #105).

An extra policy on the same role, user or group widens what the principal may do, whatever the
contracted policy says. These functions list attachments from a plan or from source; the
contract gate judges the attached documents. What can't be read is reported, never dropped.
Not modeled: group membership, and policies attached outside Terraform.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from posturanet.configfix.hcl_attrs import Unsupported, parse_literal
from posturanet.configfix.hcl_attrs import _NonLiteral as NonLiteral
from posturanet.errors import StageStop
from posturanet.iamfix.doc import policy_json
from posturanet.locate.modules import (
    Header,
    Instance,
    Target,
    Tree,
    attr_expr,
    bare,
    block_text,
    join,
    split,
)
from posturanet.models.iam import IamContract

POLICY = "aws_iam_policy"
# resource type -> {attribute naming the principal(s): kind}
ATTACHMENTS: dict[str, dict[str, str]] = {
    "aws_iam_role_policy_attachment": {"role": "role"},
    "aws_iam_user_policy_attachment": {"user": "user"},
    "aws_iam_group_policy_attachment": {"group": "group"},
    "aws_iam_policy_attachment": {"roles": "role", "users": "user", "groups": "group"},
    "aws_iam_role_policy_attachments_exclusive": {"role_name": "role"},
    "aws_iam_user_policy_attachments_exclusive": {"user_name": "user"},
    "aws_iam_group_policy_attachments_exclusive": {"group_name": "group"},
}
INLINE: dict[str, dict[str, str]] = {
    "aws_iam_role_policy": {"role": "role"},
    "aws_iam_user_policy": {"user": "user"},
    "aws_iam_group_policy": {"group": "group"},
}
ROLE = "aws_iam_role"  # can carry inline_policy blocks and managed_policy_arns itself
_ALL_TYPES = {**ATTACHMENTS, **INLINE, ROLE: {"name": "role"}}
_ADMIN = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}


@dataclass
class Extra:
    """One policy a resource puts on a principal."""

    address: str
    label: str  # what is attached, for the message
    doc: dict[str, Any] | None  # None: not readable here
    principals: set[str]  # "role/app", or the address of the role resource
    sure: bool  # False: the principal couldn't be read, so it may be a contracted one
    arn: str | None = None
    files: list[Path] = field(default_factory=list)  # source only: edits to these matter
    named: bool = True  # source only: every principal's name is a literal


def principal_id(text: str) -> str:
    """`role/app` from an ARN, a path or `role/app` itself."""
    parts = text.rsplit(":", 1)[-1].split("/")
    return f"{parts[0]}/{parts[-1]}" if len(parts) > 1 else text


def reviewed(c: IamContract, e: Extra) -> bool:
    return e.address in c.reviewed_policies or (e.arn is not None and e.arn in c.reviewed_policies)


def _is_admin(arn: str) -> bool:
    return arn.startswith("arn:aws") and arn.endswith(":iam::aws:policy/AdministratorAccess")


def _parse(value: Any) -> dict[str, Any] | None:
    try:
        doc = json.loads(value) if isinstance(value, str) else None
    except json.JSONDecodeError:
        return None
    return doc if isinstance(doc, dict) else None


# --- plan


def _side(rc: dict[str, Any], side: str) -> dict[str, Any]:
    value = rc.get("change", {}).get(side)
    return value if isinstance(value, dict) else {}


def _names(rc: dict[str, Any], side: str) -> set[str]:
    out = set()
    for attr, kind in _ALL_TYPES[str(rc.get("type"))].items():
        value = _side(rc, side).get(attr)
        for v in value if isinstance(value, list) else [value]:
            if v:
                out.add(principal_id(f"{kind}/{v}"))
    return out


def _arns(rc: dict[str, Any], side: str) -> set[str]:
    v = _side(rc, side)
    many = [*(v.get("managed_policy_arns") or []), *(v.get("policy_arns") or [])]
    return {str(a) for a in [v.get("policy_arn"), *many] if a}


def _inline(rc: dict[str, Any], side: str) -> list[str]:
    v = _side(rc, side)
    if rc.get("type") in INLINE:
        return [v["policy"]] if v.get("policy") else []
    blocks = v.get("inline_policy") or []
    return [b["policy"] for b in blocks if isinstance(b, dict) and b.get("policy")]


def _data_policies(module: dict[str, Any]) -> dict[str, Any]:
    out = {
        str((r.get("values") or {}).get("arn")): (r.get("values") or {}).get("policy")
        for r in module.get("resources", [])
        if r.get("type") == POLICY
    }
    for child in module.get("child_modules", []):
        out |= _data_policies(child)
    return out


def from_plan(
    plan: dict[str, Any],
    changed: set[str],
    c: IamContract,
    refs_of: Any,
) -> tuple[set[str], list[Extra], list[str]]:
    """(contracted principals, policies this plan newly gives a principal, notes on the
    contracted policy being detached). `refs_of(address, attrs)` reads the configuration."""
    rcs = [rc for rc in plan.get("resource_changes", []) if rc.get("mode", "managed") == "managed"]
    policies: dict[str, dict[str, Any]] = {
        str(rc.get("address")): rc for rc in rcs if rc.get("type") == POLICY
    }
    known = _data_policies((plan.get("prior_state") or {}).get("values", {}).get("root_module", {}))
    attach = [rc for rc in rcs if rc.get("type") in _ALL_TYPES]

    def policy_rc(rc: dict[str, Any], arn: str | None) -> dict[str, Any] | None:
        if arn is not None:
            for p in policies.values():
                if arn in (_side(p, "after").get("arn"), _side(p, "before").get("arn")):
                    return p
            return None
        refs = {bare(r) for r in refs_of(str(rc.get("address")), ("policy_arn",))}
        hits = [p for a, p in policies.items() if any(r.startswith(bare(a) + ".") for r in refs)]
        return hits[0] if len(hits) == 1 else None

    def own(rc: dict[str, Any], side: str) -> bool:
        if c.policy_arn in _arns(rc, side):
            return True
        if side == "after" and _side(rc, "after") and not _side(rc, "after").get("policy_arn"):
            p = policy_rc(rc, None)
            return p is not None and p.get("address") == c.resource
        return False

    mine = {principal_id(p) for p in c.principals}
    for rc in attach:
        for side in ("before", "after"):
            if own(rc, side):
                mine |= _names(rc, side)
    created = {
        bare(str(rc.get("address")))
        for rc in rcs
        if rc.get("change", {}).get("actions") == ["create"]
    }

    extras: list[Extra] = []
    notes: list[str] = []
    for rc in attach:
        address, unknown = str(rc.get("address")), _side(rc, "after_unknown")
        after = _names(rc, "after")
        if own(rc, "before") and address in changed:
            still = {n for o in attach if own(o, "after") for n in _names(o, "after")}
            if lost := sorted(_names(rc, "before") - still):
                notes.append(f"{address} detaches the contracted policy from {', '.join(lost)}")
        if not _side(rc, "after"):
            continue
        late = [a for a in _ALL_TYPES[str(rc.get("type"))] if unknown.get(a)]
        if late:
            refs = [bare(r) for r in refs_of(address, tuple(late))]
            named = [r for r in refs if r.count(".") >= 2]  # role.app.name, not role.app
            if named and all(r.rsplit(".", 1)[0] in created for r in named):
                late = []  # a principal this same plan creates
        sure = not late
        moved = after != _names(rc, "before")
        for arn in sorted(_arns(rc, "after")):
            p = policy_rc(rc, arn)
            if arn == c.policy_arn or (p is not None and p.get("address") == c.resource):
                continue
            new = address in changed and (moved or bool(late) or arn not in _arns(rc, "before"))
            if not new and (p is None or str(p.get("address")) not in changed):
                continue
            if _is_admin(arn):
                doc: dict[str, Any] | None = _ADMIN
            elif p is not None:
                late_doc = _side(p, "after_unknown").get("policy")
                doc = None if late_doc else _parse(_side(p, "after").get("policy"))
            else:
                doc = _parse(known.get(arn))
            extras.append(Extra(address, arn, doc, after, sure, arn))
        if any(unknown.get(k) for k in ("policy_arn", "policy_arns", "managed_policy_arns")):
            p = policy_rc(rc, None)
            if p is None or p.get("address") != c.resource:
                late_doc = p is None or _side(p, "after_unknown").get("policy")
                doc = None if p is None or late_doc else _parse(_side(p, "after").get("policy"))
                label = str(p.get("address")) if p else "a policy that isn't known until apply"
                extras.append(Extra(address, label, doc, after, sure))
        if address not in changed:
            continue
        had = [] if moved else _inline(rc, "before")
        for text in _inline(rc, "after"):
            if text not in had:
                extras.append(Extra(address, "an inline policy", _parse(text), after, sure))
        late_inline = unknown.get("policy") or any(
            b.get("policy") if isinstance(b, dict) else b
            for b in _seq(unknown.get("inline_policy"))
        )
        if late_inline:
            label = "an inline policy that isn't known until apply"
            extras.append(Extra(address, label, None, after, sure))
    return mine, extras, notes


def _seq(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value] if value else []


# --- source


def _literals(expr: str | None) -> list[str] | None:
    """The strings in a literal string or list; None if anything in it isn't literal."""
    if expr is None:
        return None
    try:
        value = parse_literal(expr)
    except NonLiteral:
        return None
    items = value if isinstance(value, list) else [value]
    return (
        [i for i in items if isinstance(i, str)] if all(isinstance(i, str) for i in items) else None
    )


def _items(expr: str | None) -> list[str]:
    """The element expressions of a list, or the expression itself."""
    if expr is None:
        return []
    if expr.startswith("[") and expr.endswith("]"):
        return [p.strip() for p in expr[1:-1].split(",") if p.strip()]
    return [expr]


def _header_of(tree: Tree, t: Target) -> Header | None:
    inst = tree.at(t.path)
    rtype, _, name = t.resource.partition(".")
    if inst is None or rtype == "data":
        return None
    found = list(inst.headers("resource", re.escape(rtype), re.escape(name)))
    return found[0] if len(found) == 1 else None


def _who(
    tree: Tree, inst: Instance, h: Header, rtype: str, address: str
) -> tuple[set[str], bool, bool]:
    """Names and resource addresses of the principals, whether all could be read, and whether
    each has a literal name."""
    out: set[str] = set()
    sure = named = True
    if rtype == ROLE:
        name = _literals(attr_expr(h, "name"))
        return {address, *(f"role/{n}" for n in name or [])}, True, bool(name)
    for attr, kind in ATTACHMENTS.get(rtype, INLINE.get(rtype, {})).items():
        for item in _items(attr_expr(h, attr)):
            names = _literals(item)
            if names is not None:
                out |= {f"{kind}/{n}" for n in names}
                continue
            t = tree.resolve(inst, item)
            if t is None or t.indexed or not t.resource.startswith(f"aws_iam_{kind}."):
                sure = False
                continue
            out.add(join(t.path, t.resource))
            rh = _header_of(tree, t)
            names = _literals(attr_expr(rh, "name") if rh else None)
            named = named and bool(names)
            out |= {f"{kind}/{n}" for n in names or []}
    return out, sure and bool(out), named


def _doc_at(h: Header | None) -> dict[str, Any] | None:
    if h is None:
        return None
    try:
        return policy_json(h.file.parent, h.file, h.line)
    except (Unsupported, StageStop):
        return None


def from_source(tree: Tree, c: IamContract) -> tuple[set[str], list[Extra]]:
    """(contracted principals, every other policy the code gives a principal)."""
    mine = {principal_id(p) for p in c.principals}
    linked = False
    extras: list[Extra] = []
    path, local = split(c.resource)
    for inst in tree.instances:
        for rtype in _ALL_TYPES:
            for h in inst.headers("resource", rtype, r"[\w-]+"):
                address = join(inst.path, f"{rtype}.{h.labels[1]}")
                who, sure, named = _who(tree, inst, h, rtype, address)
                files = [h.file, *(call.file for call in inst.calls)]

                def add(
                    label: str, doc: dict[str, Any] | None, arn: str | None, *more: Path
                ) -> None:
                    extras.append(
                        Extra(address, label, doc, who, sure, arn, [*files, *more], named)  # noqa: B023
                    )

                if rtype in INLINE:
                    add("an inline policy", _doc_at(h), None)
                    continue
                if rtype == ROLE:
                    body = block_text(h)
                    if "inline_policy" in body:
                        add("an inline policy", None, None)
                    if "managed_policy_arns" in body and not attr_expr(h, "managed_policy_arns"):
                        add("managed policies", None, None)  # beside a heredoc, say
                attrs = ("policy_arn", "policy_arns", "managed_policy_arns")
                for item in [i for a in attrs for i in _items(attr_expr(h, a))]:
                    arns = _literals(item)
                    if arns is not None:
                        for arn in arns:
                            if arn == c.policy_arn:
                                mine, linked = mine | who, True
                            else:
                                add(arn, _ADMIN if _is_admin(arn) else None, arn)
                        continue
                    t = tree.resolve(inst, item)
                    if t and (t.path, t.resource) == (path, local):
                        mine, linked = mine | who, True
                        continue
                    ph = _header_of(tree, t) if t and t.resource.startswith(POLICY + ".") else None
                    label = join(t.path, t.resource) if t else f"a policy set by {item[:40]}"
                    add(label, _doc_at(ph), None, *([ph.file] if ph else []))
    if not linked:
        # Role names are often built from variables. Unless the code shows what the contracted
        # policy is attached to, a role without a literal name may be one of its principals.
        for e in extras:
            e.sure = e.sure and e.named
    return mine, extras
