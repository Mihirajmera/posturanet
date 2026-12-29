"""What the uncommitted Terraform changes in a repo do, in the shape of a plan's changes (FR-61).

The source check has no plan, so it compares the working tree with the last commit (`git show
HEAD:<file>`) and hands the result to the same rules a plan gets: `destructive.judge_plan` and
`exposure.judge_plan`. Read-only: it runs `git` with fixed arguments and writes nothing.

Values that aren't literals (variables, references, expressions) are listed in `after_unknown`
and not judged. Only a plan shows every change that forces a replacement; `FORCES_NEW` lists the
common ones that lose data.
Outside a git repo there is no "before", so there are no changes to judge.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from posturanet.configfix.hcl_attrs import Block, Unsupported, _child, entries
from posturanet.destructive import NESTED_UNKNOWN
from posturanet.errors import StageStop
from posturanet.iamfix.doc import _DATA_REF, Node, _match_paren, _Parser
from posturanet.locate.hcl_index import GAP, block_span

_HEADER = re.compile(
    rf'^[ \t]*(resource|data){GAP}"?([\w-]+)"?{GAP}"?([\w-]+)"?{GAP}\{{', re.MULTILINE
)
_MOVED = re.compile(r"^[ \t]*moved\s*\{([^}]*)\}", re.MULTILINE)
_REMOVED = re.compile(r"^[ \t]*removed\s*\{([^}]*\{[^}]*\bdestroy\s*=\s*false\b)", re.MULTILINE)
_HEREDOC = re.compile(
    r"(?m)^([ \t]*[\w-]+[ \t]*=[ \t]*)<<(-?)(\w+)[ \t]*\n(.*?)\n[ \t]*\3[ \t]*$", re.S
)
# Arguments the AWS provider can't change in place on a resource that holds data.
FORCES_NEW = {
    "aws_db_instance": ("storage_encrypted", "username"),
    "aws_docdb_cluster": ("storage_encrypted",),
    "aws_dynamodb_table": ("name", "hash_key", "range_key"),
    "aws_ebs_volume": ("availability_zone", "encrypted"),
    "aws_efs_file_system": ("encrypted",),
    "aws_neptune_cluster": ("storage_encrypted",),
    "aws_rds_cluster": ("cluster_identifier", "master_username", "storage_encrypted"),
    "aws_s3_bucket": ("bucket",),
}
_TIMEOUT_S = 10
_UNREADABLE = "(unreadable)"


@dataclass(frozen=True)
class SourceChange:
    change: dict[str, Any]  # the shape of one entry of a plan's `resource_changes`
    file: Path  # the file that holds the resource now, or held it before
    line: int | None  # None when the change deletes it


@dataclass(frozen=True)
class _Found:
    file: Path
    line: int
    values: dict[str, Any]
    unknown: dict[str, bool]


def _git(repo: Path, *args: str) -> bytes | None:
    exe = shutil.which("git")
    if exe is None:
        return None
    cmd = [exe, "-c", "core.fsmonitor=false", "-C", str(repo), *args]
    try:
        proc = subprocess.run(  # noqa: S603 - fixed binary, list args, read-only commands
            cmd, capture_output=True, timeout=_TIMEOUT_S, check=False
        )
    except subprocess.TimeoutExpired as exc:  # not "no changes": the check would pass unread
        raise StageStop(
            "gate", f"git took over {_TIMEOUT_S} seconds, so changes weren't read"
        ) from exc
    except OSError:
        return None
    return proc.stdout if proc.returncode == 0 else None


def changes(repo: Path) -> list[SourceChange]:
    """Resources the working tree adds, changes or deletes since the last commit."""
    repo = repo.resolve()
    listed = _git(
        repo, "diff", "--name-only", "--no-renames", "--relative", "-z", "HEAD", "--", "*.tf"
    )
    if listed is None:
        return []  # not a git repo, or no commit yet
    new = _git(repo, "ls-files", "-o", "--exclude-standard", "-z", "--", "*.tf") or b""
    dirty = {repo / n.decode("utf-8", "replace") for n in (listed + new).split(b"\0") if n}
    out: list[SourceChange] = []
    for directory in sorted({f.parent for f in dirty}):
        now = {f: _text(f.read_bytes()) for f in sorted(directory.glob("*.tf")) if f.is_file()}
        was = {f: text for f, text in now.items() if f not in dirty}
        for f in sorted(d for d in dirty if d.parent == directory):
            old = _git(repo, "show", f"HEAD:./{f.relative_to(repo).as_posix()}")
            if old is not None:
                was[f] = _text(old)
        out += _compare(_read(was), _read(now), "\n".join(now.values()))
    return out


def _text(raw: bytes) -> str:
    return raw.decode("utf-8", "replace").replace("\r\n", "\n")


def _compare(was: dict[str, _Found], now: dict[str, _Found], text: str) -> list[SourceChange]:
    for body in _MOVED.findall(text):
        ends = dict(re.findall(r"\b(from|to)\s*=\s*([\w.-]+)", body))
        if ends.get("from") in was and ends.get("to") in now:
            was[ends["to"]] = was.pop(ends["from"])
    for body in _REMOVED.findall(text):  # Terraform forgets it; the resource stays
        for address in re.findall(r"\bfrom\s*=\s*([\w.-]+)", body):
            was.pop(address, None)
    out = []
    for address in sorted({*was, *now}):
        b, a = was.get(address), now.get(address)
        if a is not None and b is not None and (a.values, a.unknown) == (b.values, b.unknown):
            continue
        if (a and _UNREADABLE in a.unknown) or (b and a and _UNREADABLE in b.unknown):
            continue  # syntax the scanner doesn't know: nothing to compare
        after = dict(a.values) if a else None
        if a is not None and b is not None and after is not None:
            for k, v in b.values.items():  # a deleted `x = true` goes back to the default, off
                if v is True and k not in after and k not in a.unknown:
                    after[k] = False
        found = a or b
        assert found is not None
        update = ["delete", "create"] if _replaced(address, b, a) else ["update"]
        change = {
            "actions": ["delete"] if a is None else ["create"] if b is None else update,
            "before": b.values if b else None,
            "after": after,
            "after_unknown": a.unknown if a else {},
        }
        rc = {
            "address": address,
            "mode": "managed",
            "type": address.split(".")[0],
            "change": change,
        }
        out.append(SourceChange(rc, found.file, a.line if a else None))
    return out


def _replaced(address: str, b: _Found | None, a: _Found | None) -> bool:
    if a is None or b is None:
        return False
    for key in FORCES_NEW.get(address.split(".")[0], ()):
        old, new = b.values.get(key), a.values.get(key)
        if key in b.unknown or key in a.unknown:
            continue
        if isinstance(old, bool) or isinstance(new, bool):  # left out means false
            if bool(old) != bool(new):
                return True
        elif old is not None and new is not None and old != new:
            return True
    return False


# --- reading HCL


def _read(files: dict[Path, str]) -> dict[str, _Found]:
    """address -> literal values, for every resource in one module's files."""
    # a heredoc is turned into a quoted string first; `entries` can't scan one
    texts = {f: _inline_heredocs(t) for f, t in files.items()}
    headers = [(f, m) for f, t in texts.items() for m in _HEADER.finditer(t)]
    docs = {m.group(3): (texts[f], m) for f, m in headers if m.group(1) == "data"}
    out: dict[str, _Found] = {}
    for f, m in headers:
        if m.group(1) != "resource":
            continue
        text = texts[f]
        values, unknown = _values(text, _block(text, m.start()), docs)
        line = text.count("\n", 0, m.start()) + 1
        out[f"{m.group(2)}.{m.group(3)}"] = _Found(f, line, values, unknown)
    return out


def _inline_heredocs(text: str) -> str:
    """`x = <<EOF ... EOF` as `x = "..."`, followed by the newlines it had, so lines still match."""

    def quoted(m: re.Match[str]) -> str:
        body = re.sub(r"([$%])\{", r"\1 {", m.group(4))  # interpolation is text here, never a `*`
        return m.group(1) + json.dumps(body + "\n") + " " + "#\n" * (body.count("\n") + 2)

    return _HEREDOC.sub(quoted, text)


def _block(text: str, start: int) -> Block:
    open_, end = block_span(text, start)
    return Block(open_, end, "")


def _values(
    text: str, block: Block, docs: dict[str, tuple[str, re.Match[str]]]
) -> tuple[dict[str, Any], dict[str, bool]]:
    values: dict[str, Any] = {}
    unknown: dict[str, bool] = {}
    try:
        found = entries(text, block)
    except (Unsupported, StageStop):
        return {}, {_UNREADABLE: True}
    for e in found:
        if e.kind == "block":
            name = e.labels[0] if e.name == "dynamic" and e.labels else e.name
            if e.name == "dynamic":
                unknown[name] = True
                continue
            child, gone = _values(text, _child(text, e), docs)
            if gone:
                child[NESTED_UNKNOWN] = sorted(gone)
            values.setdefault(name, []).append(child)
            continue
        src = text[e.value_start : e.end]
        try:
            values[e.name] = _value(src, docs)
        except (Unsupported, StageStop):
            unknown[e.name] = True
    return values, unknown


def _value(src: str, docs: dict[str, tuple[str, re.Match[str]]]) -> Any:
    ref = _DATA_REF.match(src)
    if ref and ref.group(1) in docs:
        text, m = docs[ref.group(1)]
        return {"Statement": _statements(text, _block(text, m.start()))}
    if src.startswith("jsonencode("):
        open_ = len("jsonencode")
        return _plain(_Parser(src, _match_paren(src, open_)).value(open_ + 1))
    node = _Parser(src, len(src)).value(0)
    if node.kind == "expr":
        raise Unsupported("not a literal")
    return _plain(node)


def _plain(node: Node) -> Any:
    """JSON for a node. An expression inside it stays as its text, which matches no rule."""
    if node.kind == "obj":
        return {k: _plain(v) for k, v in node.items}
    if node.kind == "list":
        return [_plain(e) for e in node.elems]
    return f"${{{node.value}}}" if node.kind == "expr" else node.value


def _statements(text: str, block: Block) -> list[dict[str, Any]]:
    """The `statement` blocks of an `aws_iam_policy_document`, in IAM JSON shape."""
    names = {
        "effect": "Effect",
        "actions": "Action",
        "not_actions": "NotAction",
        "resources": "Resource",
        "not_resources": "NotResource",
    }
    out = []
    for raw in _values(text, block, {})[0].get("statement", []):
        st: dict[str, Any] = {"Effect": "Allow"}
        st |= {names[k]: v for k, v in raw.items() if k in names}
        for key, to in (("principals", "Principal"), ("not_principals", "NotPrincipal")):
            for p in raw.get(key, []):
                kind, ids = p.get("type"), p.get("identifiers") or []
                if kind == "*":
                    st[to] = "*"
                elif st.get(to) != "*":
                    st.setdefault(to, {}).setdefault(str(kind), []).extend(ids)
        for c in raw.get("condition", []):
            operator = st.setdefault("Condition", {}).setdefault(str(c.get("test")), {})
            operator[str(c.get("variable"))] = c.get("values")
        out.append(st)
    return out
