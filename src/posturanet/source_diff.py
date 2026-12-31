"""What the uncommitted Terraform changes in a repo do, in the shape of a plan's changes (FR-61).

The source check has no plan, so it compares the working tree with the last commit (`git show
HEAD:<file>`) and hands the result to the same rules a plan gets: `destructive.judge_plan` and
`exposure.judge_plan`. Read-only: it runs `git` with fixed arguments and writes nothing.

A `local` or a variable stands for its literal, and a `dynamic` block over a literal list or map is
written out. A variable's value comes from the `.tfvars` files, or else its default. Files Terraform
loads by itself always count; each other one (`prod.tfvars`) is judged as an environment of its own.
A changed argument of a local module call is followed into that module. An override this can't see
(`-var`, `TF_VAR_x`) may make the real value another one, so these values are used to find danger,
never to clear a contract: contracts are judged elsewhere. Other expressions are listed in
`after_unknown` and not judged. Only a plan shows every change that forces a replacement;
`FORCES_NEW` lists most of those the AWS provider (v5) declares on resources that hold data.
Outside a git repo there is no "before", so there are no changes to judge.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from posturanet.configfix.hcl_attrs import Block, Entry, Unsupported, _child, entries
from posturanet.destructive import NESTED_UNKNOWN
from posturanet.errors import StageStop
from posturanet.iamfix.doc import _DATA_REF, Node, _match_paren, _Parser
from posturanet.locate.hcl_index import GAP, block_span, is_local_source

_HEADER = re.compile(
    rf'^[ \t]*(resource|data){GAP}"?([\w-]+)"?{GAP}"?([\w-]+)"?{GAP}\{{', re.MULTILINE
)
_MOVED = re.compile(r"^[ \t]*moved\s*\{([^}]*)\}", re.MULTILINE)
_REMOVED = re.compile(r"^[ \t]*removed\s*\{([^}]*\{[^}]*\bdestroy\s*=\s*false\b)", re.MULTILINE)
_HEREDOC = re.compile(
    r"(?m)^([ \t]*[\w-]+[ \t]*=[ \t]*)<<(-?)(\w+)[ \t]*\n(.*?)\n[ \t]*\3[ \t]*$", re.S
)
# Arguments the AWS provider can't change in place on a resource that holds data.
_CLUSTER = ("cluster_identifier", "engine", "snapshot_identifier", "storage_encrypted")
_FSX = ("deployment_type", "kms_key_id", "storage_type")
FORCES_NEW = {
    "aws_backup_vault": ("kms_key_arn", "name"),
    "aws_cloudtrail": ("name",),
    "aws_cloudwatch_log_group": ("log_group_class", "name", "name_prefix"),
    "aws_db_instance": (
        "availability_zone",
        "character_set_name",
        "db_name",
        "engine",
        "kms_key_id",
        "snapshot_identifier",
        "storage_encrypted",
        "timezone",
        "username",
    ),
    "aws_docdb_cluster": (
        *_CLUSTER,
        "db_subnet_group_name",
        "kms_key_id",
        "master_username",
        "port",
    ),
    "aws_dynamodb_table": ("name", "hash_key", "range_key"),
    "aws_ebs_volume": (
        "availability_zone",
        "encrypted",
        "kms_key_id",
        "multi_attach_enabled",
        "snapshot_id",
    ),
    "aws_ecr_repository": ("name",),
    "aws_efs_file_system": (
        "availability_zone_name",
        "creation_token",
        "encrypted",
        "kms_key_id",
        "performance_mode",
    ),
    "aws_elasticache_cluster": ("cluster_id", "engine", "port", "subnet_group_name"),
    "aws_elasticache_replication_group": (
        "at_rest_encryption_enabled",
        "kms_key_id",
        "port",
        "replication_group_id",
        "subnet_group_name",
    ),
    "aws_elasticsearch_domain": ("domain_name",),
    "aws_fsx_lustre_file_system": _FSX,
    "aws_fsx_ontap_file_system": _FSX,
    "aws_fsx_windows_file_system": _FSX,
    "aws_kinesis_stream": ("name",),
    "aws_kms_key": ("customer_master_key_spec", "key_usage", "multi_region"),
    "aws_neptune_cluster": (*_CLUSTER, "kms_key_arn", "neptune_subnet_group_name", "port"),
    "aws_opensearch_domain": ("domain_name",),
    "aws_rds_cluster": (
        *_CLUSTER,
        "database_name",
        "db_subnet_group_name",
        "engine_mode",
        "kms_key_id",
        "master_username",
    ),
    "aws_redshift_cluster": (
        "cluster_identifier",
        "cluster_subnet_group_name",
        "master_username",
        "snapshot_identifier",
    ),
    "aws_route53_zone": ("name",),
    "aws_s3_bucket": ("bucket", "bucket_prefix", "object_lock_enabled"),
    "aws_secretsmanager_secret": ("name", "name_prefix"),
    "aws_sqs_queue": ("name", "name_prefix", "fifo_queue"),
    "aws_vpc": ("cidr_block",),
}
_AWS_LOCKED = re.compile(r'provider\s+"[^"]*/hashicorp/aws"\s*\{[^}]*?\bversion\s*=\s*"(\d+)\.')
_VALUE_FILES = ("*.tfvars", "*.tfvars.json")
_MODULE = re.compile(rf'^[ \t]*module{GAP}"?([\w-]+)"?{GAP}\{{', re.MULTILINE)
_META = {"source", "version", "providers", "count", "for_each", "depends_on"}
_TIMEOUT_S = 10
_NAMES = re.compile(r"^[ \t]*(locals|variable" + rf'{GAP}"?([\w-]+)"?){GAP}\{{', re.MULTILINE)
_PATH = r"((?:\.[A-Za-z_][\w-]*|\[\s*(?:\"[^\"\\]*\"|\d+)\s*\])*)"
_STRING = r'"(?:[^"\\]|\\.)*"'
_MAX_DEPTH = 5
_MAX_COPIES = 200  # blocks one `dynamic` block may stand for
_UNREADABLE = "(unreadable)"


@dataclass(frozen=True)
class SourceChange:
    change: dict[str, Any]  # the shape of one entry of a plan's `resource_changes`
    file: Path  # the file that holds the resource now, or held it before
    line: int | None  # None when the change deletes it
    causes: frozenset[Path] = frozenset()  # other changed files it comes from
    seen_with: str = ""  # the value file or module call that gives it these values
    doubt: str = ""  # what only a plan can settle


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


def committed(file: Path) -> bool:
    """Is this file in the last commit, exactly as it is now?"""
    d, name = file.parent, f"./{file.name}"
    if not _git(d, "ls-files", "--", name):
        return False
    return _git(d, "diff", "--name-only", "HEAD", "--", name) == b""


def changes(repo: Path) -> list[SourceChange]:
    """Resources the working tree adds, changes or deletes since the last commit."""
    repo = repo.resolve()
    patterns = ("*.tf", *_VALUE_FILES)
    listed = _git(
        repo, "diff", "--name-only", "--no-renames", "--relative", "-z", "HEAD", "--", *patterns
    )
    if listed is None:
        return []  # not a git repo, or no commit yet
    # `-t` marks a file git doesn't know yet with "?"
    files = _git(repo, "ls-files", "-cot", "--exclude-standard", "-z", "--", *patterns) or b""
    names = [n.decode("utf-8", "replace") for n in files.split(b"\0") if n]
    dirty = {repo / n.decode("utf-8", "replace") for n in listed.split(b"\0") if n}
    dirty |= {repo / n[2:] for n in names if n[0] == "?"}
    if not dirty:
        return []
    values = {repo / n[2:] for n in names if not n.endswith(".tf")}
    return _Work(repo, dirty, values).changes()


Given = dict[str, str | None]  # variable -> its source text; None: set, but not readable


@dataclass
class _Work:
    """The working tree next to the last commit."""

    repo: Path
    dirty: set[Path]
    values: set[Path]  # every .tfvars file git lists
    old: dict[Path, str | None] = field(default_factory=dict)

    def was(self, f: Path) -> str | None:
        if f not in self.dirty:
            return self.now(f)
        if f not in self.old:
            raw = _git(self.repo, "show", f"HEAD:./{f.relative_to(self.repo).as_posix()}")
            self.old[f] = None if raw is None else _text(raw)
        return self.old[f]

    @staticmethod
    def now(f: Path) -> str | None:
        return _text(f.read_bytes()) if f.is_file() else None

    def module(self, d: Path) -> tuple[dict[Path, str], dict[Path, str]]:
        """The .tf files of one directory, before and after."""
        files = sorted({*d.glob("*.tf"), *(f for f in self.dirty if f.parent == d and _is_tf(f))})
        was = {f: t for f in files if (t := self.was(f)) is not None}
        return was, {f: t for f in files if (t := self.now(f)) is not None}

    def value_files(self) -> dict[Path, list[Path]]:
        """Module directory -> the .tfvars files for it: in it, or below it in a directory without
        .tf files (`env/prod.tfvars`)."""
        found = self.values | {f for f in self.dirty if not _is_tf(f)}
        for d in {f.parent for f in self.dirty}:  # also files git ignores
            found |= {f for p in _VALUE_FILES for f in d.glob(p)}
        out: dict[Path, list[Path]] = {}
        for f in sorted(found):
            for d in f.parents:
                if any(d.glob("*.tf")):
                    out.setdefault(d, []).append(f)
                    break
                if d == self.repo:
                    out.setdefault(f, [])  # nothing shows which module it belongs to
                    break
        return out

    def changes(self) -> list[SourceChange]:
        value_files = self.value_files()
        lost = [f for f in self.dirty if f in value_files and f.is_file()]
        if lost:
            name = min(lost).relative_to(self.repo).as_posix()
            raise StageStop("gate", f"nothing shows which module {name} sets values for")
        used = {d for d, files in value_files.items() if self.dirty & set(files)}
        out: list[SourceChange] = []
        for d in sorted({f.parent for f in self.dirty if _is_tf(f)} | used):
            for label, was, now, files in self._environments(d, value_files.get(d, [])):
                causes = frozenset(self.dirty & set(files))
                out += self._walk(d, was, now, causes, label, 0)
        return out

    def _environments(
        self, d: Path, files: list[Path]
    ) -> list[tuple[str, Given, Given, list[Path]]]:
        """(label, values before, values after, files) for each way this module is run."""
        auto = [f for f in files if f.parent == d and _loaded_by_itself(f.name)]
        auto.sort(key=lambda f: (".auto." in f.name, f.name))  # a later file wins
        rest = [f for f in files if f not in auto]
        read = {f: (_assigned(f, self.was(f)), _assigned(f, self.now(f))) for f in files}
        # set in another environment's file only: this one's value is written somewhere else
        elsewhere: Given = {name: None for f in rest for side in read[f] for name in side or {}}
        base_was: Given = {k: v for f in auto for k, v in (read[f][0] or {}).items()}
        base_now: Given = {k: v for f in auto for k, v in (read[f][1] or {}).items()}
        if not rest:
            return [("", base_was, base_now, auto)]
        out = []
        for f in rest:
            was, now = read[f]
            if now is None:
                continue  # the environment is gone from the code
            # a new file is compared with what the module does without it
            before = base_was if was is None else {**elsewhere, **base_was, **was}
            label = f"with {f.relative_to(self.repo).as_posix()}"
            out.append((label, before, {**elsewhere, **base_now, **now}, [*auto, f]))
        return out or [("", {**elsewhere, **base_was}, {**elsewhere, **base_now}, auto)]

    def _walk(
        self,
        d: Path,
        was: Given | None,
        now: Given | None,
        causes: frozenset[Path],
        label: str,
        depth: int,
    ) -> list[SourceChange]:
        """The changes in one module, and in the local modules whose arguments change. A side is
        None when the module isn't called there."""
        old, new = self.module(d)
        before = _read(old, was) if was is not None else {}
        after = _read(new, now) if now is not None else {}
        renames = self._provider_renames(d)
        out = _compare(before, after, "\n".join(new.values()), causes, label, renames)
        if depth >= _MAX_DEPTH:
            return out
        old_calls = _calls(old, was) if was is not None else {}
        new_calls = _calls(new, now) if now is not None else {}
        below = causes | {f for f in self.dirty if f.parent == d and _is_tf(f)}
        text = "\n".join(new.values())
        for name in sorted({*old_calls, *new_calls}):
            a, b = old_calls.get(name), new_calls.get(name)
            if a == b or b is None and re.search(rf"\bfrom\s*=\s*module\.{name}\b", text):
                continue  # the same call, or one a `moved` or `removed` block explains
            if a is not None and b is not None and a[0] != b[0]:
                continue  # another module's code: only a plan shows what stays
            source, _ = b or a or ("", {})
            child = (d / source).resolve()
            if not child.is_relative_to(self.repo) or not child.is_dir():
                continue
            via = f"in module.{name}" + (f", {label}" if label else "")
            out += self._walk(child, a and a[1], b and b[1], below, via, depth + 1)
        return out

    def _provider_renames(self, d: Path) -> bool | None:
        """Does this AWS provider rename a database in place? It does from version 5; an older one
        replaces it. None when no lock file says which version is used."""
        for p in (d, *d.parents):
            lock = p / ".terraform.lock.hcl"
            if lock.is_file() and (m := _AWS_LOCKED.search(_text(lock.read_bytes()))):
                return int(m.group(1)) >= 5
            if p == self.repo:
                break
        return None


def _is_tf(f: Path) -> bool:
    return f.suffix == ".tf"


def _loaded_by_itself(name: str) -> bool:
    return name in ("terraform.tfvars", "terraform.tfvars.json") or name.endswith(
        (".auto.tfvars", ".auto.tfvars.json")
    )


def _assigned(f: Path, text: str | None) -> Given | None:
    """The variables a value file sets. None when there is no file."""
    if text is None:
        return None
    if f.suffix == ".json":
        try:
            data = json.loads(text)
            return {
                k: json.dumps(v) if "${" not in json.dumps(v) else None for k, v in data.items()
            }
        except (ValueError, AttributeError, RecursionError):
            return {name: None for name in re.findall(r'"([\w-]+)"\s*:', text)}
    body = "values {\n" + _inline_heredocs(text) + "\n}"
    try:
        found = entries(body, _block(body, 0))
    except (Unsupported, StageStop):
        return {name: None for name in re.findall(r"(?m)^\s*([\w-]+)\s*=", text)}
    return {e.name: body[e.value_start : e.end] for e in found if e.kind == "attr"}


def _calls(files: dict[Path, str], given: Given) -> dict[str, tuple[str, Given]]:
    """name -> (source, arguments), for each call of a local module."""
    texts = [_inline_heredocs(t) for t in files.values()]
    names = _Names.of(texts, given)
    out: dict[str, tuple[str, Given]] = {}
    for text in texts:
        for m in _MODULE.finditer(text):
            try:
                found = entries(text, _block(text, m.start()))
            except (Unsupported, StageStop):
                continue
            src = {e.name: text[e.value_start : e.end] for e in found if e.kind == "attr"}
            source = src.get("source", "").strip('"')
            if is_local_source(source):
                args = {k: names.literal(v) for k, v in src.items() if k not in _META}
                out[m.group(1)] = (source, args)
    return out


def _text(raw: bytes) -> str:
    return raw.decode("utf-8", "replace").replace("\r\n", "\n")


def _compare(
    was: dict[str, _Found],
    now: dict[str, _Found],
    text: str,
    causes: frozenset[Path] = frozenset(),
    seen_with: str = "",
    renames: bool | None = True,
) -> list[SourceChange]:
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
        renamed = address.startswith("aws_db_instance.") and _differs("identifier", b, a)
        replaced = _replaced(address, b, a) or renamed and renames is False
        update = ["delete", "create"] if replaced else ["update"]
        doubt = ""
        if renamed and renames is None and not replaced:
            doubt = (
                "the change renames the database: AWS provider 5 and later rename it, an older one "
                "deletes it and makes a new one; check the plan"
            )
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
        line = a.line if a else None
        out.append(SourceChange(rc, found.file, line, causes, seen_with, doubt))
    return out


def _replaced(address: str, b: _Found | None, a: _Found | None) -> bool:
    return any(_differs(key, b, a) for key in FORCES_NEW.get(address.split(".")[0], ()))


def _differs(key: str, b: _Found | None, a: _Found | None) -> bool:
    """Do both sides show the argument, with another value?"""
    if a is None or b is None or key in b.unknown or key in a.unknown:
        return False
    old, new = b.values.get(key), a.values.get(key)
    if isinstance(old, bool) or isinstance(new, bool):  # left out means false
        return bool(old) != bool(new)
    if old is None or new is None or "${" in f"{old}{new}":
        return False
    return bool(old != new)


# --- reading HCL


class _Names:
    """What `var.x`, `local.x` and a dynamic block's iterator stand for, as source text."""

    def __init__(self, known: dict[str, str]) -> None:
        self.known = known

    @classmethod
    def of(cls, texts: list[str], given: Given) -> _Names:
        known: dict[str, str] = {}
        for text in texts:
            for m in _NAMES.finditer(text):
                try:
                    found = entries(text, _block(text, m.start()))
                except (Unsupported, StageStop):
                    continue
                for e in found:
                    src = text[e.value_start : e.end]
                    if m.group(2) is None and e.kind == "attr":
                        known[f"local.{e.name}"] = src
                    elif e.name == "default" and m.group(2) not in given:
                        known[f"var.{m.group(2)}"] = src
        return cls(known | {f"var.{k}": v for k, v in given.items() if v is not None})

    def literal(self, src: str) -> str | None:
        """`src` with its names replaced, or None when that isn't a plain value."""
        full = self.expand(src)
        try:
            value = _value(full, {})
        except (Unsupported, StageStop):
            return None
        return None if "${" in json.dumps(value) else json.dumps(value, ensure_ascii=False)

    def expand(self, src: str, depth: int = 0) -> str:
        """`src` with each name that has one literal value replaced; the rest stays as is."""
        roots = "|".join(sorted({re.escape(k.split(".")[0]) for k in self.known}))
        if not roots or depth > _MAX_DEPTH:
            return src
        ref = rf"({roots})\.([A-Za-z_][\w-]*){_PATH}"

        def inside(m: re.Match[str]) -> str:
            v = self._value(m, depth)
            if isinstance(v, bool) or not isinstance(v, str | int | float):
                return m.group(0)
            return json.dumps(str(v), ensure_ascii=False)[1:-1]

        def token(m: re.Match[str]) -> str:
            if m.group(1) is None:
                return re.sub(rf"(?<!\$)\$\{{\s*{ref}\s*\}}", inside, m.group(0))
            v = self._value(m, depth)
            return m.group(0) if v is None else json.dumps(v, ensure_ascii=False)

        return re.sub(rf"{_STRING}|(?<![\w.\]-]){ref}(?![\w.\[(-])", token, src)

    def _value(self, m: re.Match[str], depth: int) -> Any:
        src = self.known.get(f"{m.group(1)}.{m.group(2)}")
        if src is None:
            return None
        try:
            value = _value(self.expand(src, depth + 1), {})
        except (Unsupported, StageStop):
            return None
        for name, key in re.findall(r"\.([\w-]+)|\[\s*\"?([^\"\]]*?)\"?\s*\]", m.group(3)):
            if isinstance(value, list) and key.isdigit() and int(key) < len(value):
                value = value[int(key)]
            elif isinstance(value, dict):
                value = value.get(name or key)
            else:
                return None
        return None if "${" in json.dumps(value) else value

    def copies(self, text: str, e: Entry) -> list[str] | None:
        """The blocks a `dynamic` block stands for. None when the code doesn't show them."""
        parts = {c.name: c for c in entries(text, _child(text, e))}
        over, content = parts.get("for_each"), parts.get("content")
        if over is None or content is None or content.kind != "block" or "labels" in parts:
            return None
        src = text[over.value_start : over.end]
        wrapped = re.fullmatch(r"(?:toset|tolist)\((.*)\)", src, re.S)
        items = _value(self.expand(wrapped.group(1) if wrapped else src), {})
        named = parts.get("iterator")
        name = text[named.value_start : named.end] if named else e.labels[0]
        if isinstance(items, dict):
            pairs = list(items.items())
        elif isinstance(items, list):
            pairs = [(v if wrapped else i, v) for i, v in enumerate(items)]
        else:
            return None
        if len(pairs) > _MAX_COPIES or "${" in json.dumps(pairs):
            return None
        body = text[content.value_start : content.end]
        return [
            "content "
            + _Names({f"{name}.key": json.dumps(k), f"{name}.value": json.dumps(v)}).expand(body)
            for k, v in pairs
        ]


def _read(files: dict[Path, str], given: Given) -> dict[str, _Found]:
    """address -> literal values, for every resource in one module's files."""
    # a heredoc is turned into a quoted string first; `entries` can't scan one
    texts = {f: _inline_heredocs(t) for f, t in files.items()}
    headers = [(f, m) for f, t in texts.items() for m in _HEADER.finditer(t)]
    docs = {m.group(3): (texts[f], m) for f, m in headers if m.group(1) == "data"}
    names = _Names.of(list(texts.values()), given)
    out: dict[str, _Found] = {}
    for f, m in headers:
        if m.group(1) != "resource":
            continue
        text = texts[f]
        values, unknown = _values(text, _block(text, m.start()), docs, names)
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
    text: str, block: Block, docs: dict[str, tuple[str, re.Match[str]]], names: _Names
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
                try:
                    copies = names.copies(text, e)
                except (Unsupported, StageStop):
                    copies = None
                if copies is None:
                    unknown[name] = True
                for copy in copies or []:
                    child, gone = _values(copy, _block(copy, 0), docs, names)
                    if gone:
                        child[NESTED_UNKNOWN] = sorted(gone)
                    values.setdefault(name, []).append(child)
                continue
            child, gone = _values(text, _child(text, e), docs, names)
            gone |= _values(text, _child(text, e), docs, _Names({}))[1]  # a default may not hold
            if gone:
                child[NESTED_UNKNOWN] = sorted(gone)
            values.setdefault(name, []).append(child)
            continue
        src = text[e.value_start : e.end]
        try:
            values[e.name] = _value(names.expand(src), docs)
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
    for raw in _values(text, block, {}, _Names({}))[0].get("statement", []):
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
