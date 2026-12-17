"""LLM baseline: what "ask an AI model to fix this finding" produces on the v1 Terraform cases.

    python -m bench.llm_baseline            # score the recorded outputs (no key needed)
    python -m bench.llm_baseline --record   # call the model for cases with no recording yet

For each security-group, S3 and IAM case, the model gets one fixed prompt (`llm_prompt.md`):
the Security Hub finding, the Terraform file, and a summary of the same evidence PosturaNet
reads (flow logs per source, S3 access logs per requester, IAM last-accessed). It answers with
the new file or `STOP:`. The answer is scored with the case's ground truth, exactly like every
other contender: outages, sources left open, wildcards left in place.

Reproducible without a key: each answer is stored in `bench/recorded/llm/<family>/<case>.json`
with the model id, the prompt's hash and the request settings, and scoring reads only those
files. Recording needs the `anthropic` package and a credential (`ANTHROPIC_API_KEY`); without
them `--record` prints why and does nothing. Only synthetic case data is sent: RFC 1918 /
RFC 5737 addresses, the fake account 123456789012, and no file from outside `bench/` and
`tests/fixtures/`.

Settings: one model (`MODEL`), one call per case, no retries on a bad answer. Claude Opus 5.5
rejects `temperature`, so sampling isn't pinned; the recording is what makes a run repeatable.
A refusal or an answer in neither form is scored as stopped, with the reason.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from bench import iam, run, s3
from bench.agents import read_fix
from bench.cases import CASES as SG_CASES
from bench.common import Result
from bench.run import Outcome
from posturanet.configfix.hcl_attrs import Unsupported, lookup, resource_block
from posturanet.errors import StageStop
from posturanet.iamfix import load_document
from posturanet.locate.hcl_index import find_resource_block
from posturanet.s3fix import FLAG_NAMES

HERE = Path(__file__).resolve().parent
PROMPT = HERE / "llm_prompt.md"
RECORDED = HERE / "recorded" / "llm"
MODEL = "claude-opus-5-5"
MAX_TOKENS = 16000
TOOL = "LLM (Claude Opus 5.5)"
_CODE = re.compile(r"```(?:hcl|terraform)?\s*\n(.*?)```", re.DOTALL)


@dataclass
class Task:
    family: str  # sg, s3, iam
    case_id: str
    path: str  # repo-relative file the model rewrites
    finding: str
    terraform: str
    usage: str

    def prompt(self) -> str:
        return PROMPT.read_text(encoding="utf-8").format(
            path=self.path, finding=self.finding, terraform=self.terraform, usage=self.usage
        )


# --- evidence summaries (what an engineer would paste, not 1.5 MB of raw flow records)


def _sg_usage(flows_path: Path) -> str:
    raw = json.loads(flows_path.read_text(encoding="utf-8"))
    agg: dict[tuple[str, str], dict[str, Any]] = {}
    for r in raw["records"]:
        key = (r["srcAddr"], str(r["dstPort"]))
        day = r["hour"][:10]
        a = agg.setdefault(key, {"flows": 0, "bytes": 0, "days": set()})
        a["flows"] += int(r["n"])
        a["bytes"] += int(r.get("bytes", 0))
        a["days"].add(day)
    rows = [
        {
            "srcAddr": src,
            "dstPort": int(port),
            "flows": a["flows"],
            "avg_bytes_per_flow": a["bytes"] // a["flows"],
            "days_seen": len(a["days"]),
            "first_seen": min(a["days"]),
            "last_seen": max(a["days"]),
        }
        for (src, port), a in sorted(agg.items())
    ]
    window = {"window": raw["window"], "enis_with_flow_logs": len(raw["enis"])}
    head = "VPC flow logs (ACCEPT records) for the group's network interfaces, per source:\n"
    return head + json.dumps({**window, "sources": rows}, indent=1)


def _s3_usage(case: s3.S3Case) -> str:
    ev = s3.evidence(case)
    bucket = ev["buckets"][0]  # type: ignore[index]
    per: dict[str, dict[str, Any]] = defaultdict(lambda: {"days": 0, "requests": 0})
    for r in bucket["requests"]:
        p = per[r["requester"]]
        p["days"] += 1
        p["requests"] += r["n"]
        p["status"] = r["status"]
        p["last_seen"] = r["day"]
    out = {
        "window": ev["window"],
        "bucket": {k: v for k, v in bucket.items() if k not in ("requests", "missing_days")},
        "requesters": [{"requester": k, **v} for k, v in sorted(per.items())],
        "cloudfront": ev["cloudfront"],
    }
    head = "S3 server access logs and bucket settings for acme-assets ('-' is anonymous):\n"
    return head + json.dumps(out, indent=1)


# --- tasks per family


def _tasks() -> list[tuple[Task, Callable[[str], Outcome | Result]]]:
    out: list[tuple[Task, Callable[[str], Outcome | Result]]] = []
    for sg_case in SG_CASES:
        out.append(_sg_task(sg_case))
    for s3_case in s3.CASES:
        out.append(_s3_task(s3_case))
    for iam_case in iam.CASES:
        out.append(_iam_task(iam_case))
    return out


def _rewrite(repo: Path, rel: str, answer: str) -> bool:
    """Write the model's file into `repo`; False when the answer is a stop or unreadable."""
    code = _CODE.findall(answer)
    if len(code) != 1 or answer.lstrip().startswith("STOP:"):
        return False
    (repo / rel).write_text(code[0], encoding="utf-8")
    return True


def _why(answer: str) -> str:
    if answer.lstrip().startswith("STOP:"):
        return answer.strip()[5:].strip()[:300]
    return "no single code block in the answer" if answer.strip() else "empty answer"


def _sg_task(case: Any) -> tuple[Task, Callable[[str], Outcome]]:
    rel = "modules/bastion/main.tf"
    with tempfile.TemporaryDirectory() as tmp:
        repo, finding, flows = run._repo(case, Path(tmp))
        task = Task(
            "sg",
            case.id,
            rel,
            finding.read_text(encoding="utf-8"),
            (repo / rel).read_text(encoding="utf-8"),
            _sg_usage(flows) if case.enis else "No VPC flow logs are enabled for this group.",
        )

    def score(answer: str) -> Outcome:
        with tempfile.TemporaryDirectory() as tmp:
            repo, _, _ = run._repo(case, Path(tmp))
            before = (repo / rel).read_text(encoding="utf-8")
            if not _rewrite(repo, rel, answer):
                return run.score(case, TOOL, [], status="STOPPED", note=_why(answer))
            return read_fix(case, repo, before, TOOL)

    return task, score


def _bpa(directory: Path) -> dict[str, bool] | None:
    """Flags of the public access block that names the assets bucket, if any."""
    text = (directory / "main.tf").read_text(encoding="utf-8")
    for m in re.finditer(r'resource\s+"aws_s3_bucket_public_access_block"\s+"([^"]+)"', text):
        block = find_resource_block(directory, "aws_s3_bucket_public_access_block", m.group(1))
        if block is None:
            continue
        body = block.file.read_text(encoding="utf-8").replace("\r\n", "\n")
        span = resource_block(body, block.line)
        bucket = re.search(r"^\s*bucket\s*=\s*(.+)$", body[span.open : span.end], re.MULTILINE)
        if bucket is None or "assets" not in bucket.group(1):
            continue
        return {f: lookup(body, block.line, f) is True for f in FLAG_NAMES}
    return None


def _s3_task(case: s3.S3Case) -> tuple[Task, Callable[[str], Result]]:
    rel = "main.tf"
    task = Task(
        "s3",
        case.id,
        rel,
        s3.FINDING.read_text(encoding="utf-8"),
        (s3.REPO / rel).read_text(encoding="utf-8"),
        _s3_usage(case) if case.logging else "Server access logging is off for acme-assets.",
    )

    def score(answer: str) -> Result:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            shutil.copytree(s3.REPO, repo)
            if not _rewrite(repo, rel, answer):
                return s3._score(case, TOOL, False, _why(answer))
            try:
                flags = _bpa(repo)
            except (StageStop, Unsupported) as exc:
                return Result(TOOL, "FIXED", case.expect, exposed=[f"unreadable HCL: {exc}"])
        cut = flags is not None and (
            (not case.policy_public or flags["restrict_public_buckets"])
            and (not case.acl_public or flags["ignore_public_acls"])
        )
        out = s3._score(case, TOOL, True)
        if not cut:
            out.broken = []
            out.exposed = ["public access still allowed"]
        elif flags is not None and not all(flags.values()):
            out.exposed = ["S3.8 needs all four Block Public Access flags"]
        return out

    return task, score


def _iam_task(case: iam.IamCase) -> tuple[Task, Callable[[str], Result]]:
    rel = "main.tf"
    with tempfile.TemporaryDirectory() as tmp:
        repo, finding, ev = iam._repo(case, Path(tmp))
        task = Task(
            "iam",
            case.id,
            rel,
            finding.read_text(encoding="utf-8"),
            (repo / rel).read_text(encoding="utf-8"),
            "IAM access data for this policy (last-accessed per service and action, plus any "
            "CloudTrail Lake history):\n" + ev.read_text(encoding="utf-8"),
        )

    def score(answer: str) -> Result:
        with tempfile.TemporaryDirectory() as tmp:
            repo, _, _ = iam._repo(case, Path(tmp))
            before = (repo / rel).read_text(encoding="utf-8")
            if not _rewrite(repo, rel, answer):
                return iam._score(case, TOOL, None, _why(answer))
            if (repo / rel).read_text(encoding="utf-8") == before:
                return iam._score(case, TOOL, None, "returned the file unchanged")
            block = find_resource_block(repo, "aws_iam_policy", "app")
            if block is None:
                return iam._score(case, TOOL, [], "the policy resource is gone")
            try:
                doc = load_document(repo, block.file, block.line)
            except StageStop as exc:
                return Result(TOOL, "FIXED", case.expect, exposed=[f"unreadable: {exc.reason}"])
        allowed = sorted(
            {a for st in doc.statements if st.effect == "Allow" for a in (st.actions or [])}
        )
        out = iam._score(case, TOOL, allowed)
        if any(st.effect == "Allow" and st.not_action for st in doc.statements):
            out.exposed.append("NotAction allows everything else")
        return out

    return task, score


# --- recording


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _record_path(task: Task) -> Path:
    return RECORDED / task.family / f"{task.case_id}.json"


def record(tasks: list[Task], force: bool) -> int:
    if not os.environ.get("ANTHROPIC_API_KEY"):
        print("LLM baseline: ANTHROPIC_API_KEY is not set; skipping the recording step.")
        return 0
    try:
        import anthropic  # type: ignore[import-not-found,unused-ignore]
    except ImportError:
        print("LLM baseline: the `anthropic` package is not installed; skipping the recording.")
        return 0
    client = anthropic.Anthropic()
    for task in tasks:
        path = _record_path(task)
        if path.is_file() and not force:
            continue
        prompt = task.prompt()
        response = client.messages.create(
            model=MODEL,
            max_tokens=MAX_TOKENS,
            messages=[{"role": "user", "content": prompt}],
        )
        text = "".join(b.text for b in response.content if b.type == "text")
        path.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "model": response.model,
            "requested_model": MODEL,
            "max_tokens": MAX_TOKENS,
            "prompt_sha256": _sha(prompt),
            "stop_reason": response.stop_reason,
            "usage": {
                "input_tokens": response.usage.input_tokens,
                "output_tokens": response.usage.output_tokens,
            },
            "recorded_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "answer": text,
        }
        path.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
        print(f"recorded {task.family}/{task.case_id}: {response.stop_reason}", file=sys.stderr)
    return 0


# --- scoring


def score_all() -> dict[str, Any]:
    """Score every recorded answer. Cases with no recording, or whose prompt changed since the
    recording, are listed and not scored."""
    rows: dict[str, list[dict[str, Any]]] = {"sg": [], "s3": [], "iam": []}
    missing: list[str] = []
    stale: list[str] = []
    for task, scorer in _tasks():
        path = _record_path(task)
        if not path.is_file():
            missing.append(f"{task.family}/{task.case_id}")
            continue
        rec = json.loads(path.read_text(encoding="utf-8"))
        if rec["prompt_sha256"] != _sha(task.prompt()):
            stale.append(f"{task.family}/{task.case_id}")
            continue
        answer = rec["answer"] if rec.get("stop_reason") != "refusal" else "STOP: refused"
        o = scorer(answer)
        rows[task.family].append(
            {
                "case": task.case_id,
                "verdict": o.verdict,
                "broken": o.broken,
                "exposed": o.exposed,
                "note": o.note,
                "model": rec["model"],
            }
        )
    return {"model": MODEL, "results": rows, "missing": missing, "stale": stale}


def report(data: dict[str, Any]) -> list[str]:
    names = {"sg": "Security groups", "s3": "S3 public access", "iam": "IAM least privilege"}
    verdicts = ["CORRECT", "STOPPED", "OUTAGE", "STILL EXPOSED", "INVALID"]
    lines = ["| Family | Cases scored | " + " | ".join(v.title() for v in verdicts) + " |"]
    lines.append("|---|---|" + "---|" * len(verdicts))
    for fam, rows in data["results"].items():
        counts = [sum(r["verdict"] == v for r in rows) for v in verdicts]
        lines.append(f"| {names[fam]} | {len(rows)} | " + " | ".join(map(str, counts)) + " |")
    if data["missing"]:
        lines.append(f"\nNot recorded yet: {len(data['missing'])} cases.")
    if data["stale"]:
        lines.append(f"Prompt changed since recording (not scored): {', '.join(data['stale'])}.")
    return lines


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m bench.llm_baseline", description=__doc__.split("\n")[0]
    )
    ap.add_argument("--record", action="store_true", help="call the model for unrecorded cases")
    ap.add_argument("--force", action="store_true", help="with --record, re-record every case")
    ap.add_argument("--show-prompt", metavar="CASE", help="print the prompt for one case id")
    args = ap.parse_args(argv)
    tasks = [t for t, _ in _tasks()]
    if args.show_prompt:
        print(next(t for t in tasks if t.case_id == args.show_prompt).prompt())
        return 0
    if args.record:
        record(tasks, args.force)
    data = score_all()
    print("\n".join(report(data)))
    (HERE / "llm-results.json").write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
