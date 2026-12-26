"""Security-group rules declared as their own resources, beside the group.

Reading them (for the contract gate and the fix) and rewriting the open ones (#115). The fix
edits only the open rule resources: one keeps its address and gets a narrower source, more are
added next to it, and one with nothing left to allow is removed.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from posturanet.configfix.hcl_attrs import (
    ABSENT,
    BLOCK,
    NonLiteral,
    Unsupported,
    entries,
    lookup,
    parse_literal,
    render,
    resource_block,
)
from posturanet.errors import StageStop
from posturanet.locate.hcl_index import GAP
from posturanet.locate.modules import (
    Header,
    Instance,
    Tree,
    Values,
    attr_expr,
    block_text,
    join,
    read_tree,
    split,
)
from posturanet.models import BehaviorContract, Diff, NetRule
from posturanet.synth.hcl_render import rules_diff
from posturanet.synth.sg_rules import (
    WORLD,
    Rule,
    SecurityGroupSource,
    canonical,
    norm_proto,
    parse_security_group,
    rules_from_state,
)
from posturanet.synth.sg_z3 import Synthesis


def _rel(repo: Path, p: Path) -> str:
    try:
        return p.resolve().relative_to(repo.resolve()).as_posix()
    except ValueError:
        return p.as_posix()


SG_TYPE = "aws_security_group"
# Standalone rules that add ingress to a group without touching the group resource itself.
RULE_TYPES = ("aws_vpc_security_group_ingress_rule", "aws_security_group_rule")
# The same rule from the Cloud Control provider, under other attribute names.
AWSCC_RULE_TYPE = "awscc_ec2_security_group_ingress"
_RULE_HEADER = re.compile(
    rf'^{GAP}resource{GAP}"?('
    + "|".join((*RULE_TYPES, AWSCC_RULE_TYPE))
    + rf')(?![\w-])"?{GAP}"?([\w-]+)"?{GAP}\{{',
    re.MULTILINE,
)


@dataclass
class SourceRule:
    """A separate ingress-rule resource, or a module call that may hold some."""

    address: str
    file_rel: str
    line: int
    target: Literal["this", "other", "unknown"]
    rules: list[Rule] | None  # None: not literal values, so PosturaNet can't read them
    files: list[str]  # its own file, and the module calls that lead to it
    indexed: bool = False  # names the group through count or for_each: maybe another instance

    def opens(self, c: BehaviorContract) -> list[NetRule]:
        from posturanet.validate.invariants import deny_holds  # `validate` imports this module

        return [d for d in c.must_deny if not deny_holds(self.rules or [], d)]

    def relevant(self, c: BehaviorContract) -> bool:
        if self.target == "other":
            return False
        return self.target == "this" or self.rules is None or bool(self.opens(c))


def source_rules(
    repo: Path, tree: Tree, group: str, *, follow_values: bool = False
) -> list[SourceRule]:
    """`follow_values` reads values set through a variable or local; see `modules.Values`."""
    path, local = split(group)
    if tree.at(path) is None:
        raise StageStop("contract", f"can't read the modules that lead to {group}", [])
    out: list[SourceRule] = []

    def target(inst: Instance, expr: str | None) -> Literal["this", "other", "unknown"]:
        t = tree.resolve(inst, expr)
        if t is None or not t.resource.startswith(SG_TYPE + ".") or t.attr != "id":
            return "unknown"
        if (t.path, t.resource) != (path, local):
            return "other"
        return "unknown" if t.indexed else "this"

    def indexed(inst: Instance, expr: str | None) -> bool:
        t = tree.resolve(inst, expr)
        return t is not None and t.indexed and (t.path, t.resource) == (path, local)

    for inst in tree.instances:
        calls = [_rel(repo, h.file) for h in inst.calls]
        expand = Values(tree, inst).expand if follow_values else None
        for file, text in inst.texts:
            for m in _RULE_HEADER.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                rel = _rel(repo, file)
                header = Header(file, text, line, m.groups())
                out.append(
                    SourceRule(
                        join(inst.path, f"{m.group(1)}.{m.group(2)}"),
                        rel,
                        line,
                        target(inst, attr_expr(header, "security_group_id")),
                        _literal_rules(text, line, m.group(1), expand),
                        [rel, *calls],
                        indexed(inst, attr_expr(header, "security_group_id")),
                    )
                )
    for inst, h in tree.remote:
        expr = attr_expr(h, "security_group_id")
        if expr is not None or re.search(r"\bsecurity_group_id\s*=", block_text(h)):
            rel = _rel(repo, h.file)
            address = join(inst.path, f"module.{h.labels[0]}")
            out.append(SourceRule(address, rel, h.line, target(inst, expr), None, [rel]))
        elif any(_given(e) and target(inst, x) == "this" for e, x in _arguments(h)):
            address = join(inst.path, f"module.{h.labels[0]}")
            rel = _rel(repo, h.file)
            out.append(SourceRule(address, rel, h.line, "this", None, [rel]))
    return out


def _arguments(h: Header) -> list[tuple[str, str]]:
    """(name, source text) of a module call's top-level arguments."""
    try:
        found = entries(h.text, resource_block(h.text, h.line))
    except (Unsupported, StageStop):
        return []
    return [(e.name, h.text[e.value_start : e.end].strip()) for e in found if e.kind == "attr"]


def _given(name: str) -> bool:
    """Could a module add rules to the group it gets under this argument name? As a source of
    traffic it can't."""
    return not name.startswith(("source_", "referenced_"))


def _literal_rules(
    text: str, line: int, rtype: str, expand: Callable[[str], str] | None = None
) -> list[Rule] | None:
    """The rules a separate rule resource adds, or None if any value isn't a literal."""
    if rtype == AWSCC_RULE_TYPE:
        return None

    def get(path: str) -> Any:
        try:
            v = lookup(text, line, path)
        except Unsupported:
            raw = attr_expr(Header(Path(), text, line, ()), path)
            if expand is None or raw is None:
                raise
            try:
                return parse_literal(expand(raw))
            except NonLiteral as exc:
                raise Unsupported(f"{path} has no single value in the source") from exc
        return None if v is ABSENT or v is BLOCK else v

    def present(path: str) -> bool:
        try:
            return get(path) is not None
        except Unsupported:
            return True

    try:
        if rtype == "aws_security_group_rule":
            kind = get("type")
            if kind != "ingress":
                return [] if kind == "egress" else None
        if present("prefix_list_id") or present("prefix_list_ids"):
            return None  # the list's entries aren't in the source
        if rtype == "aws_security_group_rule":
            entry = {
                k: get(k)
                for k in ("cidr_blocks", "ipv6_cidr_blocks", "from_port", "to_port", "protocol")
            }
        else:
            proto = get("ip_protocol")
            all_ports = proto is not None and norm_proto(proto) == "-1"
            entry = {
                "cidr_blocks": [c] if (c := get("cidr_ipv4")) else [],
                "ipv6_cidr_blocks": [c] if (c := get("cidr_ipv6")) else [],
                "from_port": -1 if all_ports else get("from_port"),
                "to_port": -1 if all_ports else get("to_port"),
                "protocol": proto,
            }
    except Unsupported:
        return None
    return rules_from_state([entry])


def rule_side(rc: dict[str, Any], side: str) -> list[Rule]:
    v = rc.get("change", {}).get(side) or {}
    if rc.get("type") == "aws_security_group_rule":
        if v.get("type") != "ingress":
            return []
        return rules_from_state([v])
    proto = v.get("ip_protocol")
    every = proto is not None and norm_proto(proto) == "-1"  # "-1" or "all": ports don't apply
    ports = (-1, -1) if every else (v.get("from_port"), v.get("to_port"))
    entry = {
        "cidr_blocks": [v["cidr_ipv4"]] if v.get("cidr_ipv4") else [],
        "ipv6_cidr_blocks": [v["cidr_ipv6"]] if v.get("cidr_ipv6") else [],
        "from_port": ports[0],
        "to_port": ports[1],
        "protocol": proto,
    }
    return rules_from_state([entry])


# What a separate rule opens. A security-group source (`source_security_group_id`) isn't here:
# it opens nothing to an address range.
RULE_VALUES = (
    "cidr_ipv4",
    "cidr_ipv6",
    "cidr_blocks",
    "ipv6_cidr_blocks",
    "prefix_list_id",
    "prefix_list_ids",
    "from_port",
    "to_port",
    "ip_protocol",
    "protocol",
    "type",
)


def group_id(plan: dict[str, Any], address: str) -> str | None:
    """The contracted group's id, from the plan's prior state or the group's own change."""
    for rc in plan.get("resource_changes", []):
        if rc.get("address") == address:
            before = rc.get("change", {}).get("before") or {}
            if before.get("id"):
                return str(before["id"])

    def walk(module: dict[str, Any]) -> str | None:
        for r in module.get("resources", []):
            if r.get("address") == address and (r.get("values") or {}).get("id"):
                return str(r["values"]["id"])
        for child in module.get("child_modules", []):
            if found := walk(child):
                return found
        return None

    return walk((plan.get("prior_state") or {}).get("values", {}).get("root_module", {}))


def some(unknown: Any) -> bool:
    """Is any part of an `after_unknown` value true?"""
    if isinstance(unknown, dict):
        return any(some(v) for v in unknown.values())
    return any(some(v) for v in unknown) if isinstance(unknown, list) else bool(unknown)


def group_rules(plan: dict[str, Any], address: str) -> list[Rule] | None:
    """The group's rules after the plan, from its separate rule resources; None if any part is
    unknown until apply."""
    sg_id = group_id(plan, address)
    if sg_id is None:
        return None
    out: set[Rule] = set()
    for rc in plan.get("resource_changes", []):
        if rc.get("type") not in RULE_TYPES:
            continue
        change = rc.get("change", {})
        unknown = change.get("after_unknown") or {}
        if unknown.get("security_group_id"):
            return None
        if (change.get("after") or {}).get("security_group_id") != sg_id:
            continue
        if any(some(unknown.get(k)) for k in RULE_VALUES):
            return None
        out |= {canonical(r) for r in rule_side(rc, "after")}
    return sorted(out)


# --- the fix (#115)

Unit = tuple[int, int, str, list[str]]  # ports, protocol and the sources that share a resource


@dataclass
class SeparateRules:
    """A group whose ingress is all in separate rule resources."""

    file: Path  # holds the open rules
    text: str  # LF line endings
    group: str
    found: list[SourceRule]

    def rules(self) -> list[Rule]:
        return sorted({canonical(rule) for r in self.found for rule in r.rules or []})

    def edit(self, repo: Path, synth: Synthesis) -> tuple[Diff, dict[str, str]]:
        """The diff, and what the plan may do to each rule resource: edit, create or delete."""
        text = self.text
        plan: dict[str, str] = {}
        waiting = _units(synth.added, self._open()[0])
        first = True
        pieces: list[tuple[int, int, str]] = []
        for r in self._open():
            blk = resource_block(text, r.line)
            start = text.rfind("\n", 0, blk.open) + 1
            old = text[start : blk.end]
            rtype = _rtype(r)
            now = {k: _cidrs(old, k, r) for k in ("cidr_blocks", "ipv6_cidr_blocks")}
            left = {k: [c for c in cidrs if c not in WORLD] for k, cidrs in now.items()}
            if any(left.values()) or _get(old, "self"):
                new = _set(old, {k: left[k] or None for k in now if left[k] != now[k]})
                plan[r.address] = "edit"
            elif waiting and any(rule.cidr == "0.0.0.0/0" for rule in r.rules or []):
                same = [u for u in waiting if u[:3] == _ports(r)]
                unit = (same or waiting)[0]
                waiting.remove(unit)
                new = _set(old, _values(rtype, unit, _ports(r)))
                plan[r.address] = "edit"
            else:
                new = ""
                plan[r.address] = "delete"
            pieces.append((start, blk.end, new))
        # What is left goes in new resources after the first open one, copied from it.
        source = self._open()[0]
        old = text[pieces[0][0] : pieces[0][1]]
        prefix, name = source.address.rsplit(".", 1)
        n = 1
        extra: list[str] = []
        for unit in waiting:
            n += 1
            while re.search(rf'"{re.escape(name)}_{n}"', text):
                n += 1
            values = _values(_rtype(source), unit, _ports(source))
            extra.append(_set(_copy(old, name, f"{name}_{n}"), values))
            plan[f"{prefix}.{name}_{n}"] = "create"
        for i, (start, end, new) in reversed(list(enumerate(pieces))):
            blocks = [b for b in [new, *(extra if i == 0 and first else [])] if b]
            before, after = text[:start], text[end:]
            if not blocks:  # leave no gap where the resource was
                after = after.removeprefix("\n")
                before = before[:-1] if before.endswith("\n\n") else before
            text = before + "\n\n".join(blocks) + after
        crlf = b"\r\n" in self.file.read_bytes()
        rel = _rel(repo, self.file)
        return rules_diff(rel, self.text, text, crlf, synth, self.group), plan

    def _open(self) -> list[SourceRule]:
        return [r for r in self.found if any(rule.is_world for rule in r.rules or [])]


def read_group(
    repo: Path, root: Path, address: str, file: Path, line: int
) -> SecurityGroupSource | SeparateRules:
    """The group's ingress as the fix can rewrite it: inline blocks, or separate resources."""
    rtype, name = split(address)[1].split(".", 1)
    tree = read_tree(root, repo)
    inst = tree.at(split(address)[0])
    expand = Values(tree, inst).expand if inst else str
    inline = parse_security_group(file, line, rtype, name, expand)
    every = source_rules(repo, tree, address, follow_values=True)
    mine = [r for r in every if r.target == "this" and r.rules != []]
    by_index = next((r for r in every if r.indexed and r.rules != []), None)
    if by_index:
        raise StageStop(
            "fix",
            f"{by_index.address} ({by_index.file_rel}:{by_index.line}) names the group by index "
            "(count or for_each); not supported",
            ["fix this group by hand"],
        )
    if not mine:
        maybe = [r for r in every if r.target == "unknown" and _may_open(r)]
        if maybe and not any(b.is_open for b in inline.blocks):
            raise StageStop(
                "fix",
                f"{maybe[0].address} may hold the open rule, but the code doesn't show which "
                "group it belongs to",
                [f"check {maybe[0].file_rel}:{maybe[0].line} and fix the rule by hand"],
            )
        return inline
    where = f"{mine[0].address} ({mine[0].file_rel}:{mine[0].line})"
    if inline.blocks:
        raise StageStop(
            "fix",
            f"{rtype}.{name} has both inline ingress and separate rules: {where}",
            ["Terraform can't manage both on one group; move the rules to one form, then re-run"],
        )
    for r in mine:
        at = f"{r.address} ({r.file_rel}:{r.line})"
        try:
            _ = [rule.net for rule in r.rules or []]
        except ValueError as exc:
            raise StageStop("fix", f"{at} has an invalid address range: {exc}", []) from exc
        if r.rules is None:
            raise StageStop(
                "fix",
                f"{at} has values that aren't literal and have no single value in the repo, so the "
                "group's rules can't be read",
                ["fix this group by hand, or write the rule's sources and ports as literals"],
            )
    opened = [r for r in mine if any(rule.is_world for rule in r.rules or [])]
    if not opened:
        return SeparateRules(file, "", address, mine)
    if len({(r.file_rel, r.address.rsplit(".", 2)[0]) for r in opened}) > 1:
        # shortcut: one file per fix; lift it when a real repo needs more
        raise StageStop(
            "fix",
            "the open rules are in more than one file: "
            + ", ".join(f"{r.file_rel}:{r.line}" for r in opened),
            ["put the group's open rules in one file, or fix them by hand"],
        )
    path = repo / opened[0].file_rel
    text = path.read_text(encoding="utf-8")
    for r in opened:
        _editable(text, r)
    return SeparateRules(path, text, address, mine)


def _may_open(r: SourceRule) -> bool:
    return r.rules is None or any(rule.cidr in WORLD for rule in r.rules)


def _editable(text: str, r: SourceRule) -> None:
    at = f"{r.address} ({r.file_rel}:{r.line})"
    try:
        names = {e.name for e in entries(text, resource_block(text, r.line))}
        body = text[resource_block(text, r.line).open : resource_block(text, r.line).end]
    except Unsupported as exc:
        raise StageStop("fix", f"{at}: {exc}", ["fix this rule by hand"]) from exc
    why = next((f"uses {n}" for n in ("count", "for_each", "dynamic") if n in names), None)
    if "lifecycle" in names and re.search(r"\b(ignore_changes|prevent_destroy)\b", body):
        why = "has a lifecycle rule that can block the change"
    if why:
        raise StageStop("fix", f"{at} {why}; not supported", ["fix this rule by hand"])


def _rtype(r: SourceRule) -> str:
    return split(r.address)[1].split(".", 1)[0]


def _ports(r: SourceRule) -> tuple[int, int, str]:
    rule = canonical((r.rules or [])[0])
    return rule.from_port, rule.to_port, rule.proto


def _units(added: list[Rule], like: SourceRule) -> list[Unit]:
    """The new rules, grouped the way the resource type holds them: one source each for
    aws_vpc_security_group_ingress_rule, a list per port for aws_security_group_rule."""
    groups: dict[tuple[int, int, str], list[Rule]] = {}
    for rule in sorted(added, key=lambda r: (r.from_port, r.to_port, r.proto, r.net)):
        groups.setdefault((rule.from_port, rule.to_port, rule.proto), []).append(rule)
    if _rtype(like) == "aws_security_group_rule":
        return [(*key, [r.cidr for r in rules]) for key, rules in groups.items()]
    return [(*key, [r.cidr]) for key, rules in groups.items() for r in rules]


def _values(rtype: str, unit: Unit, now: tuple[int, int, str]) -> dict[str, object]:
    values: dict[str, object]
    if rtype == "aws_security_group_rule":
        values = {"cidr_blocks": unit[3], "ipv6_cidr_blocks": None}
        proto = "protocol"
    else:
        values = {"cidr_ipv4": unit[3][0]}
        proto = "ip_protocol"
    if unit[:3] != now:
        values |= {"from_port": unit[0], "to_port": unit[1], proto: unit[2]}
    return values


_REFERENCE = object()  # a value that isn't a literal


def _get(block: str, name: str) -> Any:
    try:
        v = lookup(block, 1, name)
    except Unsupported:
        return _REFERENCE
    return None if v is ABSENT or v is BLOCK else v


def _cidrs(block: str, name: str, r: SourceRule) -> list[str]:
    value = _get(block, name)
    if value is _REFERENCE:
        v6 = name == "ipv6_cidr_blocks"
        return [rule.cidr for rule in r.rules or [] if (":" in rule.cidr) == v6]
    return [str(c) for c in value or []]


def _set(block: str, values: dict[str, object]) -> str:
    """The resource block with top-level attributes set, added or (None) removed."""
    for name, value in values.items():
        blk = resource_block(block, 1)
        found = next((e for e in entries(block, blk) if e.name == name), None)
        if found is None:
            if value is not None:
                last = [e for e in entries(block, blk) if e.kind == "attr"][-1]
                at = block.find("\n", last.end)
                block = f"{block[:at]}\n{blk.indent}  {name} = {render(value)}{block[at:]}"
        elif value is None:
            start = block.rfind("\n", 0, found.start)
            block = block[:start] + block[block.find("\n", found.end) :]
        elif _get(block, name) != value:
            block = block[: found.value_start] + render(value) + block[found.end :]
    return _align(block)


_ONE_LINE = re.compile(r"([ \t]+)([A-Za-z_][\w-]*)[ \t]*=[ \t]*(\S.*)")


def _align(block: str) -> str:
    """Line up `=` in each run of one-line attributes, the way `terraform fmt` does."""
    out: list[str] = []
    run: list[tuple[str, str, str]] = []

    def flush() -> None:
        width = max((len(name) for _, name, _ in run), default=0)
        out.extend(f"{indent}{name.ljust(width)} = {value}" for indent, name, value in run)
        run.clear()

    for line in block.split("\n"):
        m = _ONE_LINE.fullmatch(line)
        if m and not m.group(3).rstrip().endswith(("{", "[", "(", "<")):
            if run and run[-1][0] != m.group(1):
                flush()
            run.append((m.group(1), m.group(2), m.group(3)))
            continue
        flush()
        out.append(line)
    flush()
    return "\n".join(out)


def _copy(block: str, name: str, new_name: str) -> str:
    """A new resource with the same attributes; comments and nested blocks aren't copied."""
    blk = resource_block(block, 1)
    header = block[: blk.open].replace(f'"{name}"', f'"{new_name}"')
    attrs = [e for e in entries(block, blk) if e.kind == "attr"]
    raw = [(e.name, block[e.value_start : e.end]) for e in attrs]
    one = [f"{blk.indent}  {n} = {v}" for n, v in raw if "\n" not in v]
    many = [f"\n{blk.indent}  {n} = {v}" for n, v in raw if "\n" in v]
    return "\n".join([f"{header}{{", *one, *many, f"{blk.indent}}}"])
