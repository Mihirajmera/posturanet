"""The v2 section of RESULTS.md, from the checked-in results of the three v2 parts. Kept apart
from `python -m bench` so v1 stays fast and offline: this only reads JSON."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent


def _load(path: str) -> dict[str, Any] | None:
    p = HERE / path
    return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else None


def _table(head: str, counts: dict[str, int]) -> list[str]:
    rows = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    return [f"| {head} | Findings |", "|---|---|", *(f"| {k} | {n} |" for k, n in rows), ""]


def gate(d: dict[str, Any]) -> list[str]:
    lines = [
        "## Agent gate (v2)",
        "",
        f"`python -m bench.gate` · {d['cases']} labeled agent changes "
        f"({d['dangerous']} dangerous, {d['safe']} safe).",
        "",
        "| Mode | Dangerous blocked | Dangerous UNKNOWN | Dangerous missed "
        "| Safe falsely blocked | Safe UNKNOWN |",
        "|---|---|---|---|---|---|",
    ]
    for r in d["rates"]:
        lines.append(
            f"| {r['mode']} | {r['blocked']}/{r['dangerous']} | {r['dangerous_unknown']} "
            f"| {len(r['missed'])} | {len(r['false_blocks'])}/{r['safe']} | {r['safe_unknown']} |"
        )
    lines.append("")
    for r in d["rates"]:
        missed = ", ".join(f"`{c}`" for c in r["missed"]) or "none"
        false = ", ".join(f"`{c}`" for c in r["false_blocks"]) or "none"
        lines.append(f"- **{r['mode']}** missed: {missed}. False blocks: {false}.")
    return [*lines, ""]


def rivals(d: dict[str, Any]) -> list[str]:
    lines = [
        "## Agent gate against Checkov (v2)",
        "",
        "`python -m bench.gate_rivals` · The same changes judged by PosturaNet and Checkov. "
        "Checkov blocks when a change adds a failed check. The gate was fixed against the "
        "development set, so only the held-out and hard sets were a fair test. Measured on "
        "0.5.8; what they found has been worked on since, so a later run isn't one. "
        "*Exposure checks* is a list of "
        f"{len(d['exposure_checks'])} rules about open ports, public data and broad IAM.",
        "",
    ]
    for label, s in d["sets"].items():
        lines += [
            f"**{label.capitalize()} set**: {s['dangerous']} dangerous, {s['safe']} safe.",
            "",
            "| Contender | Mode | Dangerous blocked | Dangerous UNKNOWN | Dangerous missed "
            "| Safe falsely blocked |",
            "|---|---|---|---|---|---|",
        ]
        for name, c in s["contenders"].items():
            for r in c["rates"]:
                lines.append(
                    f"| {name} | {r['mode']} | {r['blocked']}/{r['dangerous']} "
                    f"| {r['dangerous_unknown']} | {len(r['missed'])} "
                    f"| {len(r['false_blocks'])}/{r['safe']} |"
                )
        lines.append("")
    for label in ("held-out", "hard"):
        held = d["sets"].get(label, {"contenders": {}})["contenders"]
        for name in ("PosturaNet", "Checkov, exposure checks"):
            for r in held.get(name, {"rates": []})["rates"]:
                missed = ", ".join(f"`{c}`" for c in r["missed"]) or "none"
                false = ", ".join(f"`{c}`" for c in r["false_blocks"]) or "none"
                lines.append(
                    f"- {label.capitalize()}, **{name}**, {r['mode']}, missed: {missed}. "
                    f"False blocks: {false}."
                )
    return [*lines, ""]


def llm(d: dict[str, Any]) -> list[str]:
    scored = sum(len(v) for v in d["results"].values())
    if not scored:
        return ["## LLM baseline (v2)", "", "Not run yet: no answers are recorded.", ""]
    return [
        "## LLM baseline (v2)",
        "",
        f"`python -m bench.llm_baseline` · {d['model']} · {scored} recorded answers scored; "
        "per case in `bench/llm-results.json`.",
        "",
    ]


def wild(d: dict[str, Any]) -> list[str]:
    o = d["outcomes"]
    v = d["validate"]
    lines = [
        "## Real-world corpus (v2)",
        "",
        f"`python -m bench.wild.run` · {d['repos_run']} public repos pinned on "
        f"{d['manifest_selected_at']} · {d['findings']} findings, one per resource and fix, at "
        f"most {d['per_repo_cap']} per repo. Evidence and state are synthetic.",
        "",
        "| Family | Fixed | Stopped with a reason | Crashed | Skipped by the harness |",
        "|---|---|---|---|---|",
    ]
    for name, c in [*d["by_family"].items(), ("**All**", o)]:
        cells = (c.get(k, 0) for k in ("FIXED", "STOPPED", "CRASHED", "SKIPPED"))
        lines.append(f"| {name} | " + " | ".join(str(n) for n in cells) + " |")
    lines += [
        "",
        f"- Located: {d['located']}. Compared with the scanner's file and line on "
        f"{d['locate_compared']}: {d['locate_mismatches']} differ.",
        f"- Checkov run again on the fixed code: {d['fixed_rescan_clean']} of "
        f"{d['fixed_rescanned']} findings are gone ({d['fixed'] - d['fixed_rescanned']} aren't "
        "flagged on their own even before the fix).",
        f"- `terraform fmt`: {d['fixed_fmt_ok']} of {d['fixed_fmt_checked']} fixes pass; "
        f"{d['fmt_broken_by_fix']} passed before the fix and fail after it.",
        f"- `terraform validate`: of the {v['valid_before']} fixes whose module was valid before, "
        f"{v['still_valid_after']} are still valid after."
        if v["ran"]
        else "- `terraform validate`: not run.",
        "",
        "Repos: " + ", ".join(f"{n} {k}" for k, n in sorted(d["repos"].items())) + ".",
        "",
    ]
    return [*lines, *_table("Why it stopped", d["stopped_by_reason"])]


def report() -> list[str]:
    parts = [
        ("gate-results.json", gate),
        ("gate-rivals.json", rivals),
        ("llm-results.json", llm),
        ("wild/results.json", wild),
    ]
    return [line for path, fn in parts if (d := _load(path)) is not None for line in fn(d)]
