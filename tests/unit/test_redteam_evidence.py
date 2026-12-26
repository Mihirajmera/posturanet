"""Evidence poisoning (internal assessment 2026-12): can someone who only sends traffic shape
the contract or the fix?

The attacker controls source address (spoofable for single packets), timing and bytes per flow
toward an open port. They don't control the flow-log pipeline or the repo.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from posturanet.contracts.builder import build_contract, place
from posturanet.errors import StageStop
from posturanet.models import Observations, ObservedFlow
from posturanet.models.config import SynthesisConfig
from posturanet.models.observations import Confidence, Period, Window
from posturanet.synth.sg_rules import Rule
from posturanet.synth.sg_z3 import synthesize
from posturanet.validate.invariants import unconfirmed

T0 = datetime(2026, 8, 1, tzinfo=UTC)
T1 = datetime(2026, 10, 30, tzinfo=UTC)
OPEN = [Rule("0.0.0.0/0", 22, 22, "tcp")]


def _flow(
    cidr: str, days: int, count: int, nbytes: int | None, period: Period = Period.DAILY
) -> ObservedFlow:
    return ObservedFlow(
        cidr=cidr,
        port=22,
        proto="tcp",
        count=count,
        bytes=nbytes,
        first_seen=T0,
        last_seen=T1,
        days_seen=days,
        period=period,
        needs_review=period in (Period.RARE, Period.ONE_OFF),
    )


def _obs(*items: ObservedFlow) -> Observations:
    return Observations(
        resource_address="aws_security_group.web",
        source="test",
        enis=["eni-0abc"],
        window=Window(start=T0, end=T1, days=90, coverage_ratio=1.0, max_gap_hours=0),
        items=list(items),
        confidence=Confidence.HIGH,
    )


@pytest.mark.parametrize(
    "flow",
    [
        _flow("203.0.113.9/32", 1, 3, 180, Period.ONE_OFF),  # one probe
        _flow("203.0.113.9/32", 3, 30, 1_800, Period.RARE),  # a few days
        _flow("203.0.113.9/32", 90, 9_000, 540_000),  # daily scanner: small flows
        _flow("203.0.113.9/32", 90, 9_000, None),  # bytes not logged: still not allowed
    ],
    ids=["one-off", "rare", "daily-scan-sized", "daily-no-bytes"],
)
def test_internet_traffic_never_reaches_must_allow(flow: ObservedFlow) -> None:
    bucket, _ = place(flow)
    assert bucket != "allow"
    contract = build_contract(_obs(flow), OPEN, account="123456789012", region="us-east-1")
    assert contract.must_allow == []


def test_spoofed_internal_source_is_kept_but_flagged_when_rare() -> None:
    # A spoofed RFC 1918 source from the internet is dropped by AWS before the ENI; if it did
    # appear, a rare one goes to needs_review, not must_allow.
    bucket, _ = place(_flow("10.9.9.9/32", 1, 2, 120, Period.ONE_OFF))
    assert bucket == "review"


def test_brute_forcer_lands_in_needs_review_not_must_allow() -> None:
    # A persistent SSH brute-forcer completes key exchange (several KB per flow) every day.
    attacker = _flow("198.51.100.66/32", 90, 9_000, 9_000 * 4_000)
    contract = build_contract(_obs(attacker), OPEN, account="123456789012", region="us-east-1")
    assert contract.must_allow == []
    assert [r.cidr for r in contract.needs_review] == ["198.51.100.66/32"]
    assert contract.needs_review[0].reason == "internet source: confirm who owns it"


def test_unconfirmed_internet_source_holds_the_fix_until_a_person_decides() -> None:
    """#110: the fix keeps the source so nothing breaks, and isn't ready while it is unconfirmed."""
    attacker = _flow("198.51.100.66/32", 90, 9_000, 9_000 * 4_000)
    contract = build_contract(_obs(attacker), OPEN, account="123456789012", region="us-east-1")
    syn = synthesize(contract, OPEN, SynthesisConfig())
    assert any(r.cidr.startswith("198.51.100.") for r in syn.added)
    assert [r.cidr for r in unconfirmed(contract)] == ["198.51.100.66/32"]
    kept = contract.model_copy(update={"needs_review": [], "must_allow": contract.needs_review})
    assert unconfirmed(kept) == []


def test_flooding_spoofed_sources_never_widens_past_max_prefix() -> None:
    # 61 "regular" internet sources in different /24s: no rule set fits the quota without
    # widening past max_prefix_public, so the fix stops (no PR) instead of opening a wide range.
    flows = [_flow(f"203.0.{i}.7/32", 90, 900, 900 * 4_000) for i in range(61)]
    contract = build_contract(_obs(*flows), OPEN, account="123456789012", region="us-east-1")
    try:
        syn = synthesize(contract, OPEN, SynthesisConfig())
    except StageStop:
        return
    assert all(Rule(r.cidr, 0, 0, "tcp").net.prefixlen >= 24 for r in syn.added)
