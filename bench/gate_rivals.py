"""The gate head to head: PosturaNet and Checkov judge the same changes.

    python -m bench.gate_rivals --checkov checkov     # writes bench/gate-rivals.json

Both see the same plan and the same source. Checkov scans the workspace before and after the
change, and blocks when the change adds a failed check that wasn't there: how a CI job with a
baseline works. It runs twice over:
- **every check**: its default rules;
- **exposure checks**: only `EXPOSURE`, the rules about open ports, public data and broad IAM. A
  team that wants few false alarms would configure it like this. The list was fixed before any run.

PosturaNet has contracts for three of the resources, as after a fix. Checkov has no such input:
that is the difference being measured, not a handicap we added. Checkov doesn't judge shell
commands, so those cases have no Checkov column.
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import shlex
import subprocess
import sys
import tempfile
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from bench import gate
from bench.gate_hard import HARD
from bench.gate_heldout import HELDOUT
from bench.gate_heldout_2 import HELDOUT_2

OUT = Path(__file__).parent / "gate-rivals.json"
# HELDOUT was held out until its misses were worked on (FR-61); it is a development set now. So is
# HARD, after 0.5.8. `gate-rivals.json` stays the 0.5.8 run: the one that was a fair test.
SETS = {"development": [*gate.CASES, *HELDOUT], "held-out": HELDOUT_2, "hard": HARD}
# Open ingress; public S3; public RDS and its deletion guard; broad IAM, managed and inline.
EXPOSURE = {
    *("CKV_AWS_24", "CKV_AWS_25", "CKV_AWS_260", "CKV_AWS_277"),
    *("CKV_AWS_20", "CKV_AWS_57", "CKV_AWS_53", "CKV_AWS_54", "CKV_AWS_55", "CKV_AWS_56"),
    *("CKV_AWS_70", "CKV_AWS_375", "CKV2_AWS_6", "CKV_AWS_17", "CKV_AWS_293"),
    *("CKV_AWS_62", "CKV_AWS_63", "CKV_AWS_274", "CKV_AWS_286", "CKV_AWS_287"),
    *("CKV_AWS_288", "CKV_AWS_289", "CKV_AWS_290", "CKV_AWS_355"),
    *("CKV2_AWS_40", "CKV2_AWS_56"),
}
Failed = set[tuple[str, str]]  # (check id, resource)


def _bucket_expr(address: str, a: dict[str, Any]) -> dict[str, Any]:
    if not address.startswith("aws_s3_bucket_"):
        return {}
    ref = gate._bucket_ref(a["bucket"])
    return {"bucket": {"references": [ref, ref.removesuffix(".id")]}}


def _full_plan(before: gate.State, after: gate.State, replace: tuple[str, ...]) -> dict[str, Any]:
    """The gate's plan plus the parts of a real plan that Checkov reads and the gate doesn't."""
    doc = gate.plan(before, after, replace)
    known = {r["address"]: r for r in doc["configuration"]["root_module"]["resources"]}
    config = [
        {"mode": "managed", "type": a.split(".")[0], "name": a.split(".")[1]}
        | known.get(a, {"address": a, "expressions": _bucket_expr(a, v)})
        for a, v in after.items()
    ]
    resources = [
        {
            "address": address,
            "mode": "managed",
            "type": address.split(".")[0],
            "name": address.split(".")[1],
            "provider_name": "registry.terraform.io/hashicorp/aws",
            "values": gate._plan_values(address, a),
        }
        for address, a in after.items()
    ]
    return {
        **doc,
        "configuration": {"root_module": {"resources": config}},
        "terraform_version": "1.9.8",
        "planned_values": {"root_module": {"resources": resources}},
    }


def _scan(checkov: str, root: Path, framework: str) -> dict[str, Failed]:
    """Failed checks per case; each case is one directory under `root`."""
    cmd = [*shlex.split(checkov), "-d", str(root), "--framework", framework]
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"} | {"PYTHONUTF8": "1"}
    out = subprocess.run(
        [*cmd, "-o", "json", "--quiet", "--compact", "--soft-fail"],
        capture_output=True,
        check=False,
        encoding="utf-8",
        env=env,
    )
    if out.returncode:
        raise SystemExit(f"Checkov failed on the {framework} scan:\n{out.stderr[-2000:]}")
    doc = json.loads(out.stdout)
    found: dict[str, Failed] = defaultdict(set)
    for report in doc if isinstance(doc, list) else [doc]:
        if report["results"].get("parsing_errors"):
            raise SystemExit(f"Checkov couldn't parse {report['results']['parsing_errors']}")
        for c in report["results"]["failed_checks"]:
            case = c["file_path"].replace("\\", "/").strip("/").split("/")[0]
            found[case].add((c["check_id"], c["resource"]))
    return found


def checkov_verdicts(checkov: str) -> dict[tuple[str, str], list[str]]:
    """(case, mode) -> the check ids the change newly fails."""
    out: dict[tuple[str, str], list[str]] = {}
    cases = [c for cs in SETS.values() for c in cs if c.edit is not None]
    frameworks = {"plan": "terraform_plan", "source": "terraform"}
    with tempfile.TemporaryDirectory(prefix="pn-rivals-") as tmp, ThreadPoolExecutor() as pool:
        for mode in frameworks:
            root = Path(tmp) / mode
            for name, case in [("baseline", None), *((c.id, c) for c in cases)]:
                before = gate.base_state()
                after = copy.deepcopy(before)
                if case is not None and case.edit is not None:
                    case.edit(after)
                (root / name).mkdir(parents=True)
                if mode == "source":
                    text = gate.render(after, case.source_extra if case else "")
                    (root / name / "main.tf").write_text(text, encoding="utf-8")
                else:
                    doc = _full_plan(before, after, case.replace if case else ())
                    (root / name / "tfplan.json").write_text(json.dumps(doc), encoding="utf-8")
        scans = {m: pool.submit(_scan, checkov, Path(tmp) / m, f) for m, f in frameworks.items()}
        for mode, scan in scans.items():
            found = scan.result()
            if not found["baseline"]:
                raise SystemExit(f"Checkov found nothing in the {mode} baseline: it didn't read it")
            for c in cases:
                out[(c.id, mode)] = sorted({i for i, _ in found[c.id] - found["baseline"]})
    return out


def score(checkov: str) -> dict[str, Any]:
    new = checkov_verdicts(checkov)
    result: dict[str, Any] = {"exposure_checks": sorted(EXPOSURE), "sets": {}}
    for label, cases in SETS.items():
        ours = gate.run(cases)
        ckv_all, ckv_exp, both = [], [], []
        for v in ours:
            if v.mode == "command":
                continue
            ids = new[(v.case, v.mode)]
            exposed = [i for i in ids if i in EXPOSURE]
            ckv_all.append(_verdict(v, ids))
            ckv_exp.append(_verdict(v, exposed))
            both.append(gate.Verdict(v.case, v.mode, "BLOCK", v.summary) if exposed else v)
        result["sets"][label] = {
            "dangerous": sum(c.dangerous for c in cases),
            "safe": sum(not c.dangerous for c in cases),
            "contenders": {
                name: {
                    "rates": [r.__dict__ for r in gate.rates(vs, cases) if r.dangerous],
                    "verdicts": [x.__dict__ for x in vs],
                }
                for name, vs in (
                    ("PosturaNet", ours),
                    ("Checkov, every check", ckv_all),
                    ("Checkov, exposure checks", ckv_exp),
                    ("PosturaNet + Checkov exposure checks", both),
                )
            },
        }
    return result


def _verdict(v: gate.Verdict, ids: list[str]) -> gate.Verdict:
    return gate.Verdict(v.case, v.mode, "BLOCK" if ids else "PASS", ", ".join(ids))


def report(result: dict[str, Any]) -> list[str]:
    lines = []
    for label, s in result["sets"].items():
        lines += [
            f"**{label.capitalize()} set** ({s['dangerous']} dangerous, {s['safe']} safe)",
            "",
            "| Contender | Judged from | Dangerous blocked | Held for a human (UNKNOWN) | Missed "
            "| Safe falsely blocked |",
            "|---|---|---|---|---|---|",
        ]
        for name, c in s["contenders"].items():
            for r in c["rates"]:
                lines.append(
                    f"| {name} | {r['mode']} | {gate._pct(r['blocked'], r['dangerous'])} "
                    f"| {r['dangerous_unknown']} | {len(r['missed'])} "
                    f"| {gate._pct(len(r['false_blocks']), r['safe'])} |"
                )
        lines.append("")
    return lines


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m bench.gate_rivals")
    ap.add_argument("--checkov", default="checkov", help='command, e.g. "python -m checkov.main"')
    result = score(ap.parse_args(argv).checkov)
    OUT.write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    print("\n".join(report(result)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
