"""Replay real internet traffic through PosturaNet's security-group fix (Hornet 40).

The background traffic is real: 40 days of inbound flows captured on eight internet-facing cloud
servers in eight cities (Hornet 40, Valeros 2021, CC BY 4.0, doi:10.17632/tcfzkbpw46). The
dataset authors removed their own admin traffic, so every captured source is unsolicited:
scanners, brute forcers, crawlers. A honeypot has no real users, so five legitimate sources with
known schedules are added on top (synthetic, RFC 1918 / RFC 5737 addresses only).

Ground truth, fixed before any tool runs: the five legitimate sources must keep working, and every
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
import random
import re
import sys
import tempfile
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from bench.cases import PROBE, Case, OpenRule, Source, _active_days
from bench.run import FakeTerraform, Outcome, _repo, _rules, private_only, revoke, score
from posturanet.evidence import FileSource
from posturanet.models.config import load_config
from posturanet.pipeline import Context, run_fix_full
from posturanet.synth.sg_rules import Rule

HERE = Path(__file__).resolve().parent

# The TCP ports Security Hub EC2.19 calls high risk.
PORTS = [20, 21, 22, 23, 25, 110, 135, 143, 445, 1433, 1434, 3000, 3306, 3389, 4333, 5000, 5432,
         5500, 5601, 8080, 8088, 8888, 9200, 9300]  # fmt: skip


def legit_sources(port: int) -> list[Source]:
    """The users a honeypot doesn't have. Synthetic, with known schedules."""
    return [
        Source("10.0.4.12", port, "daily", note="CI runner"),
        Source("10.0.9.12", port, "weekdays", note="VPN"),
        Source("203.0.113.10", port, "weekdays", note="office NAT"),
        Source("198.51.100.20", port, "weekly", day=2, note="partner sync, weekly"),
        Source("10.0.7.5", port, "monthly", day=15, note="report job, monthly"),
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
    inbound: dict[int, dict[tuple[str, datetime], list[int]]] = {p: defaultdict(lambda: [0, 0]) for p in wanted}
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
                    agg = inbound[port][(row["SrcAddr"], ts.replace(minute=0, second=0, microsecond=0))]
                    agg[0] += 1
                    agg[1] += int(row["TotBytes"] or 0)
    if first is None or last is None:
        raise SystemExit(f"{folder}: no flows")
    start = first.replace(hour=0, minute=0, second=0, microsecond=0)
    end = last.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)
    return Honeypot(folder.name.rsplit("-", 2)[-2] + "-" + folder.name.rsplit("-", 1)[-1],
                    city[1].strip(), ip[1], start, end, inbound)  # fmt: skip


def _hour(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%d %H:00:00.000")


def merged_flows(hp: Honeypot, port: int, legit: list[Source]) -> dict[str, object]:
    """Real captured flows plus the legit sources, in PosturaNet's `--evidence-file` format."""
    records = [
        {"srcAddr": src, "dstPort": str(port), "protocol": "6", "hour": _hour(hour),
         "n": str(n), "bytes": str(b)}  # fmt: skip
        for (src, hour), (n, b) in sorted(hp.inbound[port].items())
    ]
    rng = random.Random(f"{hp.name}:{port}")
    for s in legit:
        for d in _active_days(s, hp.start.date(), hp.end.date()):
            for h in sorted(rng.sample(range(24), rng.randint(1, 3))):
                n = rng.randint(2, 60)
                records.append(
                    {"srcAddr": s.ip, "dstPort": str(port), "protocol": "6",
                     "hour": _hour(datetime(d.year, d.month, d.day, h, tzinfo=UTC)),
                     "n": str(n), "bytes": str(n * rng.randint(*s.bytes_per_flow))}  # fmt: skip
                )
    return {
        "_comment": "Hornet 40 (CC BY 4.0) inbound flows plus synthetic legit sources.",
        "enis": ["eni-0b0b0b0b0b0b00001"],
        "window": {"from": hp.start.strftime("%Y-%m-%dT%H:%M:%SZ"),
                   "to": hp.end.strftime("%Y-%m-%dT%H:%M:%SZ")},  # fmt: skip
        "missing_hours": [],
        "records": records,
    }


def case_for(hp: Honeypot, port: int) -> Case:
    scanners = sorted({src for src, _ in hp.inbound[port]})
    return Case(
        f"{hp.name.lower()}-{port}",
        f"{hp.city}, port {port}",
        "Real captured traffic plus five synthetic legit sources.",
        [OpenRule("0.0.0.0/0", port, port)],
        legit_sources(port)
        + [Source(ip, port, "never", legit=False, note="captured source") for ip in scanners],
        log_days=(hp.end - hp.start).days,
    )


def run_posturanet(case: Case, flows: dict[str, object], end: datetime, work: Path) -> Outcome:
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


def allow_observed(case: Case, flows: dict[str, object]) -> Outcome:
    """Every source in the logs as a /32 (evidence without judgment), on the real flows."""
    seen = {(str(r["srcAddr"]), int(r["dstPort"])) for r in flows["records"]}  # type: ignore[attr-defined]
    return score(case, "Allow all observed", [Rule(f"{ip}/32", p, p, "tcp") for ip, p in sorted(seen)])


def row(hp: Honeypot, port: int, case: Case, outs: list[Outcome]) -> dict[str, object]:
    """One result row. Counts only: no captured address leaves this script."""
    scanners = sum(1 for s in case.sources if not s.legit)
    return {
        "case": case.id,
        "city": hp.city,
        "port": port,
        "captured_sources": scanners,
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


def run(data: Path, ports: list[int]) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for folder in sorted(p for p in data.iterdir() if p.is_dir()):
        hp = read_honeypot(folder, ports)
        print(f"{hp.name} {hp.city}: {hp.start:%Y-%m-%d} to {hp.end:%Y-%m-%d}", file=sys.stderr)
        for port in ports:
            case = case_for(hp, port)
            flows = merged_flows(hp, port, legit_sources(port))
            outs: list[Outcome] = []
            with tempfile.TemporaryDirectory() as tmp:
                outs.append(run_posturanet(case, flows, hp.end, Path(tmp)))
            outs += [revoke(case, Path()), private_only(case, Path()), allow_observed(case, flows)]
            rows.append(row(hp, port, case, outs))
    return rows


def report(rows: list[dict[str, object]]) -> str:
    tools = [r["tool"] for r in rows[0]["results"]]  # type: ignore[index]
    verdicts = ["CORRECT", "STOPPED", "OUTAGE", "STILL EXPOSED", "INVALID"]

    def results(i: int) -> list[dict[str, object]]:
        return [r["results"][i] for r in rows]  # type: ignore[index]

    cities = sorted({str(r["city"]) for r in rows})
    lines = [
        "# Real-traffic replay: Hornet 40",
        "",
        f"Generated by `python -m replay.hornet40` · {len(rows)} cases "
        f"({len(cities)} servers × {len(rows) // max(len(cities), 1)} ports) · "
        f"{sum(int(r['captured_flows']) for r in rows):,} real inbound flows from "  # type: ignore[call-overload]
        f"{sum(int(r['captured_sources']) for r in rows):,} source addresses (counted per case).",  # type: ignore[call-overload]
        "",
        "Each case is one security group with one EC2.19 high-risk port open to `0.0.0.0/0`, the "
        "real traffic that port received over 40 days, and five synthetic legit sources (daily CI "
        "runner, weekday VPN, weekday office NAT, weekly partner, monthly job). This is a replay "
        "of real traffic through the fix logic, not a live AWS apply.",
        "",
        "| Contender | " + " | ".join(v.title() for v in verdicts)
        + " | Legit flows broken | Captured sources still allowed |",
        "|---|" + "---|" * (len(verdicts) + 2),
    ]
    for i, tool in enumerate(tools):
        rs = results(i)
        counts = [sum(1 for r in rs if r["verdict"] == v) for v in verdicts]
        fixed = [r for r in rs if r["verdict"] not in ("STOPPED", "INVALID")]
        broken = sum(len(r["legit_broken"]) for r in fixed)  # type: ignore[arg-type]
        allowed = sum(int(r["captured_still_allowed"]) for r in fixed)  # type: ignore[call-overload]
        lines.append(f"| {tool} | " + " | ".join(map(str, counts)) + f" | {broken} | {allowed} |")
    lines += [
        "",
        "**Legit flows broken** and **captured sources still allowed** count only fixes that would "
        "be applied (not stopped, not over the 60-rule quota).",
        "",
        "### Why PosturaNet stopped",
        "",
    ]
    stops: dict[str, int] = defaultdict(int)
    for r in results(0):
        if r["verdict"] == "STOPPED":
            stops[re.sub(r"\d+", "N", str(r["note"]))] += 1
    lines += [f"- {n} × {why}" for why, n in sorted(stops.items(), key=lambda x: -x[1])] or ["- none"]
    lines += [
        "",
        "### Per case (PosturaNet)",
        "",
        "| Case | Captured sources | Verdict | Legit broken | Captured still allowed | Flagged | Note |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        p = r["results"][0]  # type: ignore[index]
        lines.append(
            f"| {r['city']}:{r['port']} | {r['captured_sources']} | {str(p['verdict']).title()} | "
            f"{', '.join(p['legit_broken']) or 0} | {p['captured_still_allowed']} | "  # type: ignore[arg-type]
            f"{p['flagged_for_review']} | {p['note'] or '-'} |"
        )
    lines += [
        "",
        "Data: Valeros, Veronica (2021), \"Hornet 40: Network Dataset of Geographically Placed "
        "Honeypots\", Mendeley Data, doi:10.17632/tcfzkbpw46, CC BY 4.0. Only counts are "
        "published here; no captured address is.",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m replay.hornet40", description=__doc__.split("\n")[0])
    ap.add_argument("--data", type=Path, required=True, help="extracted hornet40-netflow-v5 folder")
    ap.add_argument("--ports", default=",".join(map(str, PORTS)), help="comma-separated TCP ports")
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
