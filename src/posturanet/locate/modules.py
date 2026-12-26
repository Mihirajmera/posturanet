"""The Terraform module tree read from source, and what a reference in it points to.

For the contract gate: a rule or policy attachment may sit in another module than the resource
it acts on, and name it through a variable, a local or a module output. `Tree.resolve` follows
those. Anything it can't follow is None, which the gate treats as "could be the one" (NFR-1).
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path

from posturanet.configfix.hcl_attrs import (
    NonLiteral,
    Unsupported,
    entries,
    parse_literal,
    resource_block,
)
from posturanet.errors import StageStop
from posturanet.locate.hcl_index import GAP, find_module_source, is_local_source

_MAX_DEPTH = 10
_REF = re.compile(r"((?:data\.)?[A-Za-z_][\w-]*\.[A-Za-z_][\w-]*)(\[[^\]]*\])?\.([A-Za-z_]\w*)")
_VAR = re.compile(r"var\.([\w-]+)")
_LOCAL = re.compile(r"local\.([\w-]+)")
_OUTPUT = re.compile(r"module\.([\w-]+)(\[[^\]]*\])?\.([\w-]+)")
_INDEX = re.compile(r'\[(?:"[^"]*"|[^\]"]*)\]')
_MODULE = re.compile(r"module\.([\w-]+)\.")

ModulePath = tuple[str, ...]


def bare(address: str) -> str:
    """An address without its count or for_each indexes."""
    return _INDEX.sub("", address)


def split(address: str) -> tuple[ModulePath, str]:
    """(module names, "type.name") of an address, without indexes."""
    text = bare(address)
    return tuple(_MODULE.findall(text)), _MODULE.sub("", text)


def join(path: ModulePath, local: str) -> str:
    return "".join(f"module.{p}." for p in path) + local


@dataclass(frozen=True)
class Header:
    """A block's header line. `text` has LF line endings."""

    file: Path
    text: str
    line: int  # 1-based
    labels: tuple[str, ...]


@dataclass(frozen=True)
class Target:
    path: ModulePath
    resource: str  # "type.name"
    attr: str
    indexed: bool  # through count or for_each, so it may be another instance


@dataclass
class Instance:
    """One module call (or the root). The same directory called twice gives two instances."""

    path: ModulePath
    directory: Path
    calls: tuple[Header, ...] = ()  # module blocks from the root down to here

    @cached_property
    def texts(self) -> list[tuple[Path, str]]:
        return [
            (p, p.read_text(encoding="utf-8").replace("\r\n", "\n"))
            for p in sorted(self.directory.glob("*.tf"))
            if p.is_file()
        ]

    def headers(self, keyword: str, *labels: str) -> Iterator[Header]:
        """Blocks `keyword "label" ... {`, in any spelling Terraform accepts. Each of `labels`
        is a regex for one label."""
        parts = "".join(rf'"?({label})(?![\w-])"?{GAP}' for label in labels)
        header = re.compile(rf"(?m)^{GAP}{keyword}(?![\w-]){GAP}{parts}\{{")
        for file, text in self.texts:
            for m in header.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                yield Header(file, text, line, m.groups())


def attr_expr(header: Header, name: str) -> str | None:
    """The source text of a top-level attribute; None if absent, repeated or unreadable."""
    try:
        blk = resource_block(header.text, header.line)
        found = [e for e in entries(header.text, blk) if e.name == name]
    except (Unsupported, StageStop):
        return None
    if len(found) != 1 or found[0].kind != "attr":
        return None
    return header.text[found[0].value_start : found[0].end].strip()


def _is_nothing(expr: str) -> bool:
    """A constant that isn't plainly one or more: `0`, `{}`, `toset([])`, `1 - 1`."""
    if re.search(r"[A-Za-z_][\w-]*(\[[^\]]*\])?\.[A-Za-z_]", expr):  # var.x, local.x, data...
        return False
    if re.fullmatch(r'"?[1-9]\d*"?', expr):
        return False
    return not re.search(r'"[^"]+"|=', expr)


def set_at(directory: Path, raw: str) -> str:
    """Where a `var.x` or `local.x` in `raw` gets its literal value, as a next step (#116).
    "" when `raw` names neither, or the module doesn't set it to a literal."""
    m = re.search(r"\b(var|local)\.([\w-]+)", raw)
    if not m:
        return ""
    kind, name = m.groups()
    inst = Instance((), directory)
    if kind == "var":
        found = [
            (h, attr_expr(h, "default"), "default")
            for h in inst.headers("variable", re.escape(name))
        ]
    else:
        found = [(h, attr_expr(h, name), name) for h in inst.headers("locals")]
    for h, value, attr in found:
        if value is None:
            continue
        try:
            parse_literal(value)
        except NonLiteral:
            continue
        blk = resource_block(h.text, h.line)
        entry = next(e for e in entries(h.text, blk) if e.name == attr)
        at = f"{h.file.name}:{h.text.count(chr(10), 0, entry.start) + 1}"
        if kind == "local":
            return f"{m.group(0)} is set at {at}; check what else uses it, then change it there"
        return (
            f"{m.group(0)} has its default at {at}; check that no module call or tfvars file "
            "overrides it, then change it there"
        )
    return ""


def block_text(header: Header) -> str:
    try:
        blk = resource_block(header.text, header.line)
    except (Unsupported, StageStop):
        return ""
    return header.text[blk.open : blk.end]


@dataclass
class Tree:
    instances: list[Instance]
    remote: list[tuple[Instance, Header]] = field(default_factory=list)  # calls we can't read

    def at(self, path: ModulePath) -> Instance | None:
        return next((i for i in self.instances if i.path == path), None)

    def resolve(self, inst: Instance, expr: str | None, depth: int = 0) -> Target | None:
        """The resource attribute `expr` stands for, seen from `inst`."""
        if expr is None or depth > _MAX_DEPTH:
            return None
        expr = expr.strip()
        if m := re.fullmatch(r'"\$\{([^{}]+)\}"', expr):
            expr = m.group(1).strip()
        if m := _VAR.fullmatch(expr):
            if not inst.calls:
                return None
            parent = self.at(inst.path[:-1])
            value = attr_expr(inst.calls[-1], m.group(1))
            return self.resolve(parent, value, depth + 1) if parent else None
        if m := _LOCAL.fullmatch(expr):
            values = [v for h in inst.headers("locals") if (v := attr_expr(h, m.group(1)))]
            return self.resolve(inst, values[0], depth + 1) if len(values) == 1 else None
        if m := _OUTPUT.fullmatch(expr):
            child = self.at((*inst.path, m.group(1)))
            if child is None:
                return None
            outputs = list(child.headers("output", re.escape(m.group(3))))
            value = attr_expr(outputs[0], "value") if len(outputs) == 1 else None
            found = self.resolve(child, value, depth + 1)
            if found and m.group(2):
                return Target(found.path, found.resource, found.attr, True)
            return found
        if m := _REF.fullmatch(expr):
            if m.group(1).split(".")[0] in ("each", "self", "path", "terraform"):
                return None
            return Target(inst.path, m.group(1), m.group(3), bool(m.group(2)))
        return None

    def bucket(self, inst: Instance, expr: str | None) -> tuple[str | None, Target | None]:
        """(literal name, `aws_s3_bucket` resource) that a bucket expression stands for."""
        for _ in range(_MAX_DEPTH):
            if expr is None:
                return None, None
            try:
                value = parse_literal(expr)
            except NonLiteral:
                pass
            else:
                return (value, None) if isinstance(value, str) else (None, None)
            m = _VAR.fullmatch(expr.strip())
            if not m:
                break
            parent = self.at(inst.path[:-1]) if inst.calls else None
            passed = attr_expr(inst.calls[-1], m.group(1)) if inst.calls else None
            if parent is None or passed is None:
                return None, None
            inst, expr = parent, passed
        t = self.resolve(inst, expr)
        if t is None or not t.resource.startswith("aws_s3_bucket."):
            return None, None
        t = Target(t.path, t.resource, "id", t.indexed)
        owner = self.at(t.path)
        if owner is None or t.indexed:
            return None, t
        found = list(owner.headers("resource", *map(re.escape, t.resource.split("."))))
        return self.bucket(owner, attr_expr(found[0], "bucket"))[0] if len(found) == 1 else None, t

    def turned_off(self, address: str) -> tuple[str, Path] | None:
        """(reason, file) when a literal `count = 0` or empty `for_each` on the resource, or on a
        module call around it, means Terraform creates nothing. Values from variables aren't
        followed: they are how modules switch features on."""
        path, local = split(address)
        inst = self.at(path)
        rtype, _, name = local.partition(".")
        if inst is None:
            return None
        own = inst.headers("resource", re.escape(rtype), re.escape(name))
        for h in [*inst.calls, *own]:
            for attr in ("count", "for_each"):
                expr = attr_expr(h, attr)
                if expr is not None and _is_nothing(expr):
                    what = "module " + h.labels[0] if len(h.labels) == 1 else local
                    return f"{what} has {attr} = {expr[:40]}", h.file
        return None

    def moved(self, address: str) -> tuple[str, Path] | None:
        """(new address, file of the last `moved` block) when the code moves `address`."""
        steps: list[tuple[str, str, Path]] = []
        for inst in self.instances:
            for h in inst.headers("moved"):
                old, new = attr_expr(h, "from"), attr_expr(h, "to")
                if old and new:
                    steps.append((join(inst.path, old), join(inst.path, new), h.file))
        found: Path | None = None
        for _ in range(_MAX_DEPTH):
            for old, new, file in steps:
                if address == old or address.startswith(old + "."):
                    address, found = new + address[len(old) :], file
                    break
            else:
                break
        return (address, found) if found else None


def read_tree(root: Path, repo: Path) -> Tree:
    """Every module reachable from `root` through local sources inside the repo."""
    top = Instance((), root.resolve())
    tree = Tree([top])
    queue = [top]
    while queue:
        inst = queue.pop(0)
        for h in inst.headers("module", r"[\w-]+"):
            source = (attr_expr(h, "source") or "").strip('"')
            if not source:  # a block with a heredoc, say: read it the way locate does
                source = (find_module_source(inst.directory, h.labels[0]) or ("",))[0]
            directory = (inst.directory / source).resolve()
            inside = directory.is_relative_to(repo.resolve()) and directory.is_dir()
            if not is_local_source(source) or not inside or len(inst.path) >= _MAX_DEPTH:
                tree.remote.append((inst, h))
                continue
            child = Instance((*inst.path, h.labels[0]), directory, (*inst.calls, h))
            tree.instances.append(child)
            queue.append(child)
    return tree
