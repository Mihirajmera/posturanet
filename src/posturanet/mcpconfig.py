"""Narrow a repo's MCP config from what the agent did (FR-62, docs/design/ai-agents.md Part B).

Edits one JSON file a team keeps in its repo (`.mcp.json`, `.vscode/mcp.json`): a filesystem
server's folders, an unpinned npm package, a credential written in `env`. Anything it can't settle
from the log or the repo becomes a note for a person, and that entry stays as it is.

It never removes a server. The recorder logs tool calls, not reads of a server's resources and
prompts, so "never called" doesn't show that a server is unused.
"""

from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath
from typing import Any

from posturanet.errors import StageStop
from posturanet.exposure import SECRET_NAME

# tool -> its `path` is itself the folder it needs; for the others it is the folder around it
_FOLDER_TOOLS = {"directory_tree", "list_directory", "list_directory_with_sizes", "search_files"}
_NO_PATH = {"list_allowed_directories"}
_FILESYSTEM = re.compile(r"@modelcontextprotocol/server-filesystem(@[\w.-]+)?")
_PACKAGE = re.compile(r"(@[\w.-]+/)?[\w.-]+")
_VERSION = re.compile(r"\d+\.\d+\.\d+[\w.+-]*")
Calls = list[tuple[str, Any]]  # (tool, its arguments, or None when the log leaves them out)


def _stop(reason: str, *steps: str) -> StageStop:
    return StageStop("agent", reason, list(steps), unknown=True)


def _once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len({k for k, _ in pairs}) != len(pairs):
        raise ValueError("a key is there twice")
    return dict(pairs)


def _servers(text: str, name: str) -> tuple[dict[str, Any], dict[str, Any]]:
    try:
        data = json.loads(text, object_pairs_hook=_once)
        servers = data.get("mcpServers", data.get("servers"))
        if not all(isinstance(s, dict) for s in servers.values()):
            raise ValueError("a server isn't an object")
    except (ValueError, AttributeError, RecursionError) as exc:
        raise _stop(
            f"{name} can't be read as an MCP config",
            "it must be JSON without comments, with mcpServers or servers",
        ) from exc
    return data, servers


def _log_name(name: str, args: list[Any]) -> str:
    """The name the recorder logs a server under: its --server-name, or the key here."""
    for i, a in enumerate(args):
        if a == "--server-name" and i + 1 < len(args):
            return str(args[i + 1])
        if str(a).startswith("--server-name="):
            return str(a).split("=", 1)[1]
    return name


def _folders_used(calls: Calls) -> set[PurePosixPath] | None:
    """The folders the calls needed. None when a call doesn't show its paths."""
    used = set()
    for tool, args in calls:
        if tool in _NO_PATH:
            continue
        if not isinstance(args, dict):
            return None
        many = args.get("paths")
        found = [args[k] for k in ("path", "source", "destination") if k in args]
        found += many if isinstance(many, list) else []
        if not found:
            return None
        for p in found:
            # relative, `..`, or cut short by the recorder: it doesn't say which folder
            if not isinstance(p, str) or not p.startswith("/") or ".." in p or "…" in p:
                return None
            path = PurePosixPath(p)
            used.add(path if tool in _FOLDER_TOOLS else path.parent)
    return used


def _common(paths: list[PurePosixPath]) -> PurePosixPath:
    first = paths[0]
    return next(p for p in (first, *first.parents) if all(q.is_relative_to(p) for q in paths))


def _narrow_folders(args: list[Any], calls: Calls) -> tuple[list[Any], str | None]:
    """The arguments with each allowed folder cut to what was used, or why they stay."""
    at = next(i for i, a in enumerate(args) if _FILESYSTEM.fullmatch(str(a))) + 1
    allowed = args[at:]
    if not allowed or not all(isinstance(d, str) and re.match(r"/(?!.*\.\.)", d) for d in allowed):
        return args, "its folders aren't plain absolute paths, so they weren't narrowed"
    used = _folders_used(calls)
    if used is None:
        return args, "the log doesn't show every path it used, so its folders weren't narrowed"
    kept = []
    for d in allowed:
        under = sorted(p for p in used if p.is_relative_to(d))
        if under and (folder := str(_common(under))) not in kept:
            kept.append(folder)
    if not kept:
        return args, "no recorded call used its folders; check whether it is needed"
    return [*args[:at], *kept], None


def _pin(args: list[Any], locked: dict[str, Any]) -> tuple[list[Any], str | None]:
    """`npx package` with the version from the repo's lockfile."""
    at = next((i + 1 for i, a in enumerate(args) if a == "npx"), None)
    while at is not None and at < len(args) and args[at] in ("-y", "--yes"):
        at += 1
    if at is None or at >= len(args):
        return args, None
    package = str(args[at]).removesuffix("@latest")
    if not _PACKAGE.fullmatch(package):
        return args, None  # pinned already, or not a plain package name
    version = str((locked.get(f"node_modules/{package}") or {}).get("version"))
    if not _VERSION.fullmatch(version):
        return args, f"{package} has no fixed version; choose one you have checked"
    return [*args[:at], f"{package}@{version}", *args[at + 1 :]], None


def _reference(path: Path) -> str | None:
    """How this file refers to an environment variable. None when we don't know."""
    if path.name == ".mcp.json":
        return "${%s}"
    return "${env:%s}" if path.parent.name == ".vscode" else None


def _locked(repo: Path) -> dict[str, Any]:
    try:
        packages = json.loads((repo / "package-lock.json").read_text(encoding="utf-8"))["packages"]
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return {}
    return packages if isinstance(packages, dict) else {}


def narrow(text: str, path: Path, repo: Path, calls: dict[str, Calls]) -> tuple[str, list[str]]:
    """The new config and the notes for a person. `calls`: per server in the log."""
    data, servers = _servers(text, path.name)
    before = json.dumps(data)
    locked, ref, notes = _locked(repo), _reference(path), []
    for name, server in servers.items():
        args = server.get("args") or []
        if not isinstance(args, list):
            raise _stop(f"{path.name}: the args of {name} aren't a list")
        whys: list[str | None] = []
        logged = calls.get(_log_name(name, args))
        if logged is None:
            whys.append("it isn't in the log, so its access wasn't judged")
        elif not logged:
            whys.append(
                "no tool was called; check whether the agent reads its resources before removing it"
            )
        elif any(_FILESYSTEM.fullmatch(str(a)) for a in args):
            args, why = _narrow_folders(args, logged)
            whys.append(why)
        command = [server.get("command"), *args]
        pinned, why = _pin(command, locked)
        whys.append(why)
        if "args" in server:
            server["args"] = pinned[1:]
        env = server.get("env")
        for key, value in env.items() if isinstance(env, dict) else []:
            if SECRET_NAME.search(key) and isinstance(value, str) and value and "${" not in value:
                if ref:
                    env[key] = ref % key
                whys.append(
                    f"{key} was written in the file: replace the credential itself, since the old "
                    "one stays in the Git history"
                    + ("" if ref else ", and read it from the environment")
                )
        notes += [f"{name}: {w}" for w in whys if w]
    if json.dumps(data) == before:
        return text, notes
    indent = re.search(r"\n([ \t]+)\"", text)
    out = json.dumps(data, indent=indent.group(1) if indent else 2, ensure_ascii=False) + "\n"
    return out, notes
