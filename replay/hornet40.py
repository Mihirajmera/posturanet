"""Replay real internet traffic through PosturaNet's security-group fix (Hornet 40).

The background traffic is real: 40 days of inbound flows captured on eight internet-facing cloud
servers in eight cities (Hornet 40, Valeros 2021, CC BY 4.0, doi:10.17632/tcfzkbpw46). The
dataset authors removed their own admin traffic, so every captured source is unsolicited:
scanners, brute forcers, crawlers. A honeypot has no real users, so legitimate sources with known
schedules are added on top (synthetic, RFC 1918 / RFC 5737 addresses only).

Ground truth, fixed before any tool runs: the legitimate sources must keep working, and every
captured source must be blocked. Each (honeypot, port) pair is one case: a security group with
that port open to 0.0.0.0/0. PosturaNet runs its real pipeline (`run_fix_full`, check mode) on the
merged flow logs; the bench baselines run on the same case.

    python -m replay.hornet40 --data path/to/hornet40-netflow-v5

The dataset is not in this repo. See replay/README.md for the download and its checksum.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import random
import re
import sys
import tempfile
from collections import Counter, defaultdict
from collections.abc import Iterable
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from itertools import product, repeat
from pathlib import Path
from typing import Any

from bench.cases import PROBE, Case, OpenRule, Source, _active_days
from bench.run import QUOTA, FakeTerraform, Outcome, _repo, _rules, private_only, revoke, score

from posturanet.contracts.builder import SCAN_BYTES_PER_FLOW
from posturanet.evidence import FileSource
from posturanet.models.config import load_config
from posturanet.pipeline import Context, run_fix_full
from posturanet.synth.sg_rules import Rule

HERE = Path(__file__).resolve().parent

# The TCP ports Security Hub EC2.19 calls high risk. Nothing listened on them, so an attacker
# never got past the TCP handshake.
CLOSED_PORTS = [20, 21, 22, 23, 25, 110, 135, 143, 445, 1433, 1434, 3000, 3306, 3389, 4333, 5000,
                5432, 5500, 5601, 8080, 8088, 8888, 9200, 9300]  # fmt: skip
LIVE_PORT = 902  # the honeypots' own sshd: the one port where attackers met a real service

REGULAR = "regular users"
HARD = "regular + hard-to-see users"
CHECK_IP = "198.51.100.77"
CHECK_BYTES = (400, 1_200)  # a health check: legitimate, but the size of a probe


def legit_sources(port: int, profile: str) -> list[Source]:
    """The users a honeypot doesn't have. Synthetic, with known schedules."""
    regular = [
        Source("10.0.4.12", port, "daily", note="CI runner"),
        Source("10.0.9.12", port, "weekdays", note="VPN"),
        Source("203.0.113.10", port, "weekdays", note="office NAT"),
        Source("198.51.100.20", port, "weekly", day=2, note="partner sync, weekly"),
        Source("10.0.7.5", port, "monthly", day=15, note="report job, monthly"),
    ]
    if profile == REGULAR:
        return regular
    return [
        *regular,
        Source(CHECK_IP, port, "daily", note="uptime check, tiny flows from the internet"),
        Source("203.0.113.99", port, "monthly", day=15, note="contractor, monthly, internet"),
    ]


@dataclass
class Honeypot:
    name: str  # Geo-1 .. Geo-8
    city: str
    ip: str
    start: datetime
    end: datetime
    # port -> (src, hour) -> [flows, bytes]
    inbound: dict[int, dict[tuple[str, datetime], list[int]]] = field(default_factory=dict)


_TS = "%Y/%m/%d %H:%M:%S.%f"


def read_honeypot(folder: Path, ports: Iterable[int]) -> Honeypot:
    """Inbound TCP flows to `ports` from one honeypot folder of the NetFlow v5 CSV export."""
    readme = (folder / "README.md").read_text(encoding="utf-8")
    ip = re.search(r"Honeypot IP:\s*([0-9.]+)", readme)
    city = re.search(r"Honeypot location:\s*(.+)", readme)
    if not ip or not city:
        raise SystemExit(f"{folder}: README has no honeypot IP or location")
    wanted = set(ports)
    inbound: dict[int, dict[tuple[str, datetime], list[int]]] = {
        p: defaultdict(lambda: [0, 0]) for p in wanted
    }
    first = last = None
    for path in sorted(folder.glob("*_netflow-v5.csv")):
        with path.open(newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh):
                try:
                    ts = datetime.strptime(row["StartTime"], _TS).replace(tzinfo=UTC)
                except (TypeError, ValueError):
                    continue
                first = ts if first is None or ts < first else first
                last = ts if last is None or ts > last else last
                if row["Proto"] != "tcp" or row["DstAddr"] != ip[1] or not row["SrcAddr"]:
                    continue
                try:
                    port = int(row["Dport"])
                except (TypeError, ValueError):
                    continue
                if port in wanted:
                    agg = inbound[port][
                        (row["SrcAddr"], ts.replace(minute=0, second=0, microsecond=0))
                    ]
                    agg[0] += 1
                    agg[1] += int(row["TotBytes"] or 0)
    if first is None or last is None:
        raise SystemExit(f"{folder}: no flows")
    start = first.replace(hour=0, minute=0, second=0, microsecond=0)
    end = last.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)
    name = "-".join(folder.name.split("-")[-2:])
    return Honeypot(name, city[1].strip(), ip[1], start, end, inbound)


def _hour(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%d %H:00:00.000")


def merged_flows(hp: Honeypot, port: int, legit: list[Source]) -> dict[str, Any]:
    """Real captured flows plus the legit sources, in PosturaNet's `--evidence-file` format."""
    records = [
        {
            "srcAddr": src,
            "dstPort": str(port),
            "protocol": "6",
            "hour": _hour(hour),
            "n": str(n),
            "bytes": str(b),
        }  # fmt: skip
        for (src, hour), (n, b) in sorted(hp.inbound[port].items())
    ]
    rng = random.Random(f"{hp.name}:{port}")
    for s in legit:
        size = CHECK_BYTES if s.ip == CHECK_IP else s.bytes_per_flow
        for d in _active_days(s, hp.start.date(), hp.end.date()):
            for h in sorted(rng.sample(range(24), rng.randint(1, 3))):
                n = rng.randint(2, 60)
                records.append(
                    {
                        "srcAddr": s.ip,
                        "dstPort": str(port),
                        "protocol": "6",
                        "hour": _hour(datetime(d.year, d.month, d.day, h, tzinfo=UTC)),
                        "n": str(n),
                        "bytes": str(n * rng.randint(*size)),
                    }  # fmt: skip
                )
    return {
        "_comment": "Hornet 40 (CC BY 4.0) inbound flows plus synthetic legit sources.",
        "enis": ["eni-0b0b0b0b0b0b00001"],
        "window": {
            "from": hp.start.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "to": hp.end.strftime("%Y-%m-%dT%H:%M:%SZ"),
        },  # fmt: skip
        "missing_hours": [],
        "records": records,
    }


def case_for(hp: Honeypot, port: int, profile: str) -> Case:
    scanners = sorted({src for src, _ in hp.inbound[port]})
    return Case(
        f"{hp.name.lower()}-{port}",
        f"{hp.city}, port {port}",
        f"Real captured traffic plus synthetic {profile}.",
        [OpenRule("0.0.0.0/0", port, port)],
        legit_sources(port, profile)
        + [Source(ip, port, "never", legit=False, note="captured source") for ip in scanners],
        log_days=(hp.end - hp.start).days,
    )


def run_posturanet(case: Case, flows: dict[str, Any], end: datetime, work: Path) -> Outcome:
    """`bench.run.posturanet`, with the real flows in place of the generated ones."""
    repo, finding, flows_path = _repo(case, work)
    flows_path.write_text(json.dumps(flows), encoding="utf-8")
    config, _ = load_config(repo)
    ctx = Context(
        mode="check",
        evidence=FileSource(flows_path),
        terraform=FakeTerraform(live_before=_rules(case)),
        clock=lambda: end,
    )
    record, proposal = run_fix_full(str(finding), repo, config, ctx)
    if proposal is None or record.result != "VALIDATED":
        stopped = next((s for s in record.stages if s.status.value in ("fail", "unknown")), None)
        why = stopped.summary if stopped else (record.why or record.result)
        return score(case, "PosturaNet", [], status="STOPPED", note=why)
    after = sorted({*proposal.synthesis.kept, *proposal.synthesis.added})
    out = score(case, "PosturaNet", after, note=record.result_detail or "")
    out.flagged = [f"{s.cidr}:{s.port}" for s in proposal.contract.needs_review]
    return out


def allow_observed(case: Case, flows: dict[str, Any]) -> Outcome:
    """Every source in the logs as a /32 (evidence without judgment), on the real flows."""
    seen = sorted({(r["srcAddr"], int(r["dstPort"])) for r in flows["records"]})
    rules = [Rule(f"{ip}/32", p, p, "tcp") for ip, p in seen]
    if len(rules) > QUOTA:  # AWS rejects it, and scoring sources x rules would take minutes
        note = f"{len(rules)} rules exceed the {QUOTA}-rule quota; AWS rejects it"
        return Outcome("Allow all observed", "INVALID", [r.label() for r in rules], note=note)
    return score(case, "Allow all observed", rules)


def row(hp: Honeypot, port: int, case: Case, outs: list[Outcome]) -> dict[str, Any]:
    """One result row. Counts only: no captured address leaves this script."""
    sizes: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for (src, _), (n, b) in hp.inbound[port].items():
        sizes[src][0] += n
        sizes[src][1] += b
    return {
        "case": case.id,
        "city": hp.city,
        "port": port,
        "captured_sources": len(sizes),
        "captured_over_scan_size": sum(b / n >= SCAN_BYTES_PER_FLOW for n, b in sizes.values()),
        "captured_flows": sum(n for n, _ in hp.inbound[port].values()),
        "results": [
            {
                "tool": o.tool,
                "verdict": o.verdict,
                "legit_broken": o.broken,  # synthetic addresses only
                "captured_still_allowed": sum(1 for e in o.exposed if PROBE not in e),
                "new_address_allowed": any(PROBE in e for e in o.exposed),
                "flagged_for_review": len(o.flagged),
                "rules": len(o.rules),
                "note": o.note if o.status != "FIXED" else "",
            }
            for o in outs
        ],
    }


def run_honeypot(folder: Path, ports: list[int]) -> list[dict[str, Any]]:
    hp = read_honeypot(folder, ports)
    rows = []
    for port, profile in product(ports, (REGULAR, HARD)):
        case = case_for(hp, port, profile)
        flows = merged_flows(hp, port, legit_sources(port, profile))
        with tempfile.TemporaryDirectory() as tmp:
            ours = run_posturanet(case, flows, hp.end, Path(tmp))
        baselines = [revoke(case, Path()), private_only(case, Path()), allow_observed(case, flows)]
        rows.append({"users": profile, **row(hp, port, case, [ours, *baselines])})
    print(f"{hp.name} {hp.city}: {hp.start:%Y-%m-%d} to {hp.end:%Y-%m-%d}", file=sys.stderr)
    return rows


def run(data: Path, ports: list[int]) -> list[dict[str, Any]]:
    folders = sorted(p for p in data.iterdir() if p.is_dir())
    with ProcessPoolExecutor(max_workers=min(8, os.cpu_count() or 1)) as pool:
        return [r for rows in pool.map(run_honeypot, folders, repeat(ports)) for r in rows]


def table(title: str, rows: list[dict[str, Any]]) -> list[str]:
    """Verdict counts per contender for one group of cases, and what PosturaNet got wrong."""
    verdicts = ["CORRECT", "STOPPED", "OUTAGE", "STILL EXPOSED", "INVALID"]
    lines = [
        f"## {title}",
        "",
        f"{len(rows)} cases · {sum(r['captured_flows'] for r in rows):,} captured flows · "
        f"{sum(r['captured_sources'] for r in rows):,} captured sources (counted per case), "
        f"{sum(r['captured_over_scan_size'] for r in rows):,} of them averaging "
        f"{SCAN_BYTES_PER_FLOW:,} bytes or more per flow.",
        "",
        "| Contender | "
        + " | ".join(v.capitalize() for v in verdicts)
        + " | Legit sources blocked | Captured sources still allowed |",
        "|---|" + "---|" * (len(verdicts) + 2),
    ]
    for i, tool in enumerate(r["tool"] for r in rows[0]["results"]):
        rs = [r["results"][i] for r in rows]
        counts = [str(sum(r["verdict"] == v for r in rs)) for v in verdicts]
        applied = [r for r in rs if r["verdict"] not in ("STOPPED", "INVALID")]
        blocked = sum(len(r["legit_broken"]) for r in applied)
        allowed = sum(r["captured_still_allowed"] for r in applied)
        lines.append(f"| {tool} | {' | '.join(counts)} | {blocked} | {allowed} |")
    ours = [r["results"][0] for r in rows]
    misses = Counter(re.sub(r":\d+ ", " ", b) for r in ours for b in r["legit_broken"])
    misses.update(f"stopped: {r['note']}" for r in ours if r["verdict"] == "STOPPED")
    exposed = [r for r in ours if r["captured_still_allowed"]]
    if exposed:
        misses["captured sources left allowed"] = len(exposed)
    lines += ["", "PosturaNet's misses:" if misses else "PosturaNet's misses: none.", ""]
    lines += [f"- {n} of {len(rows)} cases: {what}" for what, n in misses.most_common()]
    return [*lines, ""] if misses else lines


def report(rows: list[dict[str, Any]]) -> str:
    groups = {
        "Regular users, ports with nothing listening": [
            r for r in rows if r["users"] == REGULAR and r["port"] != LIVE_PORT
        ],
        f"Regular users, port {LIVE_PORT} with a live SSH server": [
            r for r in rows if r["users"] == REGULAR and r["port"] == LIVE_PORT
        ],
        "Harder: two more users chosen to look like scanners": [
            r for r in rows if r["users"] == HARD
        ],
    }
    lines = [
        "# Real-traffic replay: Hornet 40",
        "",
        "Generated by `python -m replay.hornet40`. What it measures and what it can't: "
        "[README.md](README.md). Per-case counts: [results.json](results.json).",
        "",
        "**The attack traffic is real. The legitimate users are synthetic.** We chose their "
        "addresses, schedules and session sizes, because a honeypot has no real users. This "
        "replays logs through the fix logic with a Terraform test double; nothing was applied "
        "to AWS.",
        "",
    ]
    for title, group in groups.items():
        if group:
            lines += table(title, group)
    lines += [
        "**Correct**: every legit source still works and every captured source is blocked. "
        "**Outage**: the fix blocks a legit source. **Still exposed**: it leaves a captured "
        f"source allowed. **Invalid**: over AWS's {QUOTA}-rule quota. The last two columns count "
        "only fixes that could be applied.",
        "",
        'Data: Valeros, Veronica (2021), "Hornet 40: Network Dataset of Geographically Placed '
        'Honeypots", Mendeley Data, doi:10.17632/tcfzkbpw46, CC BY 4.0. Only counts are '
        "published here; no captured address is.",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m replay.hornet40", description=__doc__.split("\n")[0]
    )
    ap.add_argument("--data", type=Path, required=True, help="extracted hornet40-netflow-v5 folder")
    ap.add_argument(
        "--ports",
        default=",".join(map(str, [*CLOSED_PORTS, LIVE_PORT])),
        help="comma-separated TCP ports",
    )
    ap.add_argument("--out", type=Path, default=HERE, help="where RESULTS.md and results.json go")
    args = ap.parse_args(argv)
    if not args.data.is_dir():
        ap.error(f"--data is not a folder: {args.data}")
    rows = run(args.data, [int(p) for p in args.ports.split(",")])
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "results.json").write_text(json.dumps(rows, indent=1) + "\n", encoding="utf-8")
    (args.out / "RESULTS.md").write_text(report(rows), encoding="utf-8")
    print(f"wrote {args.out / 'RESULTS.md'}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
