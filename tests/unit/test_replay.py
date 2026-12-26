"""The Hornet 40 replay on a tiny synthetic capture in the dataset's format. The dataset itself
isn't in the repo. RFC 5737 addresses only."""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))

from replay import hornet40 as h  # noqa: E402

POT = "192.0.2.10"
SCANNER = "198.51.100.200"
HEADER = "StartTime,Dur,Proto,SrcAddr,Sport,Dir,DstAddr,Dport,State,sTos,dTos,TotPkts,TotBytes,SrcBytes,SrcPkts"  # noqa: E501


def _line(day: str, proto: str, src: str, dst: str, port: str, size: int = 112) -> str:
    return (
        f"{day} 02:10:00.000001,0.1,{proto},{src},50000,   ->,{dst},{port},S_RA,0,0,2,{size},58,1"
    )


@pytest.fixture
def pot(tmp_path: Path) -> Path:
    folder = tmp_path / "Honeypot-Cloud-DigitalOcean-Geo-1"
    folder.mkdir()
    (folder / "README.md").write_text(
        f"    Honeypot location: Testville\n    Honeypot IP: {POT} \n", encoding="utf-8"
    )
    rows = [
        _line("2021/04/24", "tcp", SCANNER, POT, "22"),
        _line("2021/04/24", "tcp", SCANNER, POT, "22", 88),
        _line("2021/05/20", "tcp", "198.51.100.201", POT, "22"),
        _line("2021/06/02", "tcp", SCANNER, POT, "8443"),  # port not asked for
        _line("2021/04/24", "udp", SCANNER, POT, "22"),
        _line("2021/04/24", "tcp", POT, SCANNER, "22"),  # outbound
        _line("2021/04/24", "tcp", "", POT, "22"),
        _line("2021/04/24", "tcp", SCANNER, POT, ""),
        "bad,row",
    ]
    (folder / "2021-04-24_x_netflow-v5.csv").write_text(
        "\n".join([HEADER, *rows]) + "\n", encoding="utf-8"
    )
    return folder


def test_reads_only_inbound_tcp_on_the_chosen_ports(pot: Path) -> None:
    hp = h.read_honeypot(pot, [22])
    assert (hp.name, hp.city) == ("Geo-1", "Testville")
    assert (hp.start, hp.end) == (
        datetime(2021, 4, 24, tzinfo=UTC),
        datetime(2021, 6, 3, tzinfo=UTC),
    )
    assert hp.inbound == {
        22: {
            (SCANNER, datetime(2021, 4, 24, 2, tzinfo=UTC)): [2, 200],
            ("198.51.100.201", datetime(2021, 5, 20, 2, tzinfo=UTC)): [1, 112],
        }
    }


def test_replay_scores_and_publishes_no_captured_address(pot: Path) -> None:
    """Pinned: regular users are kept; the two that look like scanners are a known miss."""
    rows = h.run_honeypot(pot, [22])
    verdicts = {r["users"]: [x["verdict"] for x in r["results"]] for r in rows}
    assert verdicts == {
        h.REGULAR: ["CORRECT", "OUTAGE", "OUTAGE", "STILL EXPOSED"],
        h.HARD: ["OUTAGE", "OUTAGE", "OUTAGE", "STILL EXPOSED"],
    }
    hard = rows[1]["results"][0]
    assert [b.split(":")[0] for b in hard["legit_broken"]] == [h.CHECK_IP, "203.0.113.99"]
    assert rows[0]["captured_sources"] == 2 and rows[0]["captured_flows"] == 3

    text = h.report(rows)
    assert "The legitimate users are synthetic" in text and "CC BY 4.0" in text
    assert "1 of 1 cases: 203.0.113.99 (contractor, monthly, internet)" in text
    for captured in (SCANNER, "198.51.100.201", POT):
        assert captured not in text + json.dumps(rows)
