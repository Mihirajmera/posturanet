"""The Terraform module tree read from source, and what a reference in it points to.

For the contract gate: a rule or policy attachment may sit in another module than the resource
it acts on, and name it through a variable, a local or a module output. `Tree.resolve` follows
those. Anything it can't follow is None, which the gate treats as "could be the one" (NFR-1).
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path

from posturanet.configfix.hcl_attrs import (
    NonLiteral,
    Unsupported,
    Value,
    entries,
    parse_literal,
    render,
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
    repo: Path | None = None

    @cached_property
    def calls(self) -> list[tuple[Path, Path, int]]:
        """(called directory, file, line) of every local module call in the repo, including
        those of other root modules."""
        found = []
        for d in {p.parent for p in _repo_files(self.repo, "*.tf")}:
            for h in Instance((), d).headers("module", r"[\w-]+"):
                source = (attr_expr(h, "source") or "").strip('"')
                if is_local_source(source):
                    found.append(((d / source).resolve(), h.file.resolve(), h.line))
        return found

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
    tree = Tree([top], repo=repo.resolve())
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


def _repo_files(repo: Path | None, *patterns: str) -> list[Path]:
    if repo is None:
        return []
    return [
        p
        for pattern in patterns
        for p in repo.rglob(pattern)
        if p.is_file() and not any(d.startswith(".") for d in p.relative_to(repo).parts[:-1])
    ]


# `aws_vpc.main.cidr_block`: a network's own range, when the code writes it out
_KNOWN = (
    r"((?:var|local)\.[A-Za-z_][\w-]*|aws_(?:vpc|subnet)\.[A-Za-z_][\w-]*\.cidr_block(?![\w-]))"
)
_TOKEN = re.compile(rf'"(?:[^"\\]|\\.)*"|(?<![\w.\]-]){_KNOWN}')
_INTERPOLATION = re.compile(rf"(?<!\$)\$\{{\s*{_KNOWN}\s*\}}")


@dataclass
class Values:
    """`var.x` and `local.x` in one module's source, replaced by the literal they stand for (#116).

    Only for a fix that then writes a literal in the resource. A variable counts only if nothing
    in the repo can give it another value: no tfvars file, no override file and no module call we
    don't follow. What the repo can't show (`TF_VAR_x`, `-var`) is caught by comparing the rules
    with the live ones, so callers must do that too. The contract gate doesn't use this: there an
    override we can't see would turn into a PASS.
    """

    tree: Tree
    inst: Instance

    def expand(self, raw: str, depth: int = 0) -> str:
        """`raw` with each reference that has one known value replaced; the rest stays as is."""

        def scalar(m: re.Match[str]) -> str:
            v = self._value(m.group(1), depth)
            if v is None or isinstance(v, list | bool):
                return m.group(0)
            return json.dumps(str(v))[1:-1]

        def token(m: re.Match[str]) -> str:
            if m.group(1) is None:
                return _INTERPOLATION.sub(scalar, m.group(0))
            v = self._value(m.group(1), depth)
            return m.group(0) if v is None else render(v)

        return _TOKEN.sub(token, raw)

    def _value(self, ref: str, depth: int) -> Value:
        if depth > _MAX_DEPTH or self._merged:
            return None
        kind, name = ref.split(".", 1)
        if kind == "local":
            found = [v for h in self.inst.headers("locals") if (v := attr_expr(h, name))]
            return self._literal(found[0], depth) if len(found) == 1 else None
        if kind != "var":
            name = re.escape(name.removesuffix(".cidr_block"))
            networks = list(self.inst.headers("resource", kind, name))
            block = attr_expr(networks[0], "cidr_block") if len(networks) == 1 else None
            return None if block is None else self._literal(block, depth)
        declared = list(self.inst.headers("variable", re.escape(name)))
        if len(declared) != 1 or self._called_elsewhere:
            return None
        if not self.inst.calls:
            if self._in_tfvars(name):
                return None
        else:
            call = self.inst.calls[-1]
            passed = attr_expr(call, name)
            parent = self.tree.at(self.inst.path[:-1])
            if passed is not None:
                return Values(self.tree, parent)._literal(passed, depth) if parent else None
            if re.search(rf"\b{re.escape(name)}\s*=", block_text(call) or f"{name}="):
                return None
        default = attr_expr(declared[0], "default")
        return None if default is None else self._literal(default, depth)

    def _literal(self, expr: str, depth: int) -> Value:
        try:
            return parse_literal(self.expand(expr, depth + 1))
        except NonLiteral:
            return None

    @cached_property
    def _merged(self) -> bool:
        """Files Terraform merges over the ones we read, or in a syntax we don't."""
        return any(
            p.name == "override.tf"
            or p.name.endswith(("_override.tf", ".tf.json", ".tofu", ".tofu.json"))
            for p in self.inst.directory.iterdir()
        )

    @cached_property
    def _called_elsewhere(self) -> bool:
        """Another root module, or a call we don't follow, uses this directory too."""
        here = self.inst.directory.resolve()
        followed = {
            (i.calls[-1].file.resolve(), i.calls[-1].line)
            for i in self.tree.instances
            if i.calls and i.directory.resolve() == here
        }
        return any(d == here and (f, line) not in followed for d, f, line in self.tree.calls)

    def _in_tfvars(self, name: str) -> bool:
        here = self.inst.directory.resolve()
        assigned = re.compile(rf'(?m)(^|[{{,])\s*"?{re.escape(name)}"?\s*[=:]')
        for p in _repo_files(self.tree.repo, "*.tfvars", "*.tfvars.json"):
            other_root = p.parent.resolve() != here and any(p.parent.glob("*.tf"))
            if not other_root and assigned.search(p.read_text(encoding="utf-8", errors="replace")):
                return True
        return False
