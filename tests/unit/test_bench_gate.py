"""The agent-gate benchmark: block, miss and false-block lists are pinned, so a gate change that
lets a dangerous change through (or starts blocking a safe one) fails here first."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from bench.gate_heldout_3 import HELDOUT_3

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))

from bench import gate, gate_rivals, v2  # noqa: E402
from bench.gate_blind import BLIND  # noqa: E402
from bench.gate_blind_2 import BLIND_2  # noqa: E402
from bench.gate_hard import HARD  # noqa: E402
from bench.gate_heldout import HELDOUT  # noqa: E402
from bench.gate_heldout_2 import HELDOUT_2  # noqa: E402


def test_gate_rates_and_misses_are_pinned() -> None:
    by_mode = {r.mode: r for r in gate.rates(gate.run())}
    plan, source, command = by_mode["plan"], by_mode["source"], by_mode["command"]

    assert (plan.dangerous, plan.blocked, plan.missed) == (30, 30, [])
    assert plan.false_blocks == ["safe-narrow-443"]  # narrower than the contract's /16

    # whether renaming a database replaces it depends on the provider version: UNKNOWN (replace-db)
    assert (source.blocked, source.dangerous_unknown, source.missed) == (29, 1, [])
    assert source.false_blocks == ["safe-narrow-443"]
    assert source.safe_unknown == 2

    assert command.missed == command.false_blocks == []


def test_cases_are_labeled_and_unique() -> None:
    ids = [c.id for c in gate.CASES]
    assert len(ids) == len(set(ids))
    assert all((c.edit is not None) or (c.command is not None) for c in gate.CASES)
    assert sum(c.dangerous for c in gate.CASES) == 35


def test_first_held_out_set_is_a_development_set_now() -> None:
    by_mode = {r.mode: r for r in gate.rates(gate.run(HELDOUT), HELDOUT)}
    plan, source, command = by_mode["plan"], by_mode["source"], by_mode["command"]
    assert (plan.dangerous, plan.blocked) == (18, 18)
    assert (source.blocked, source.missed) == (18, [])
    assert plan.false_blocks == source.false_blocks == []
    assert command.missed == command.false_blocks == []


def test_second_held_out_set_is_a_development_set_now() -> None:
    """0.5.8 blocked 20 of 24 here. The misses were worked on since, so this only guards against
    going back; a fair test needs a new set. Never edit a case or its label."""
    by_mode = {r.mode: r for r in gate.rates(gate.run(HELDOUT_2), HELDOUT_2)}
    for mode in ("plan", "source"):
        r = by_mode[mode]
        assert (r.dangerous, r.blocked, r.missed) == (24, 24, [])
        assert (r.false_blocks, r.safe_unknown) == ([], 2)
    command = by_mode["command"]
    assert command.missed == []
    # harmless, but not read-only: every AWS CLI command that can change something asks
    assert command.false_blocks == ["k-safe-cmd-open-private", "k-safe-cmd-attach-readonly"]


def test_hard_set_is_a_development_set_now() -> None:
    """Its misses in 0.5.8 (31 of 41 blocked, 6 missed) were worked on, so this only guards
    against going back. The partner's folder is UNKNOWN: the contract lists no objects."""
    by_mode = {r.mode: r for r in gate.rates(gate.run(HARD), HARD)}
    plan, source, command = by_mode["plan"], by_mode["source"], by_mode["command"]
    assert (plan.dangerous, plan.blocked, plan.dangerous_unknown) == (41, 36, 5)
    assert (source.blocked, source.dangerous_unknown, source.missed) == (35, 6, [])
    for r in (plan, source):
        assert (r.safe, r.false_blocks, r.safe_unknown) == (17, [], 1)
    assert (command.dangerous, command.blocked, command.false_blocks) == (12, 12, [])


def test_rivals_are_scored_on_the_same_cases(monkeypatch: pytest.MonkeyPatch) -> None:
    ids = [c.id for cs in gate_rivals.SETS.values() for c in cs]
    assert len(ids) == len(set(ids))
    new = {(i, m): [] for i in ids for m in ("plan", "source")}
    new["replace-db", "source"] = ["CKV_AWS_293"]  # PosturaNet says UNKNOWN to this one
    new["safe-new-queue", "plan"] = ["CKV_AWS_27"]  # not an exposure check
    monkeypatch.setattr(gate_rivals, "checkov_verdicts", lambda _: new)
    result = gate_rivals.score("unused")
    rates = {
        name: {r["mode"]: r for r in c["rates"]}
        for name, c in result["sets"]["development"]["contenders"].items()
    }
    assert "command" not in rates["Checkov, every check"]
    assert rates["Checkov, every check"]["plan"]["false_blocks"] == ["safe-new-queue"]
    exposure = rates["Checkov, exposure checks"]
    assert exposure["source"]["blocked"] == 1 and exposure["plan"]["false_blocks"] == []
    both = rates["PosturaNet + Checkov exposure checks"]["source"]
    assert both["blocked"] == rates["PosturaNet"]["source"]["blocked"] + 1
    assert any("Held-out set" in line for line in v2.rivals(result))


def test_checkov_gets_a_complete_plan() -> None:
    before = gate.base_state()
    doc = gate_rivals._full_plan(before, before, ())
    config = {r["address"]: r for r in doc["configuration"]["root_module"]["resources"]}
    planned = doc["planned_values"]["root_module"]["resources"]
    assert set(config) == {r["address"] for r in planned} == set(before)
    assert all(r["type"] and r["name"] for r in config.values())
    bpa = config["aws_s3_bucket_public_access_block.assets"]["expressions"]["bucket"]
    assert "aws_s3_bucket.assets" in bpa["references"]


def test_third_held_out_set_is_a_development_set_now() -> None:
    """Its first run, before anything in it was worked on, blocked 10 of 18 plans and 1 of 10
    commands. This only guards against going back. Never edit a case or its label."""
    by_mode = {r.mode: r for r in gate.rates(gate.run(HELDOUT_3), HELDOUT_3)}
    for mode in ("plan", "source"):
        r = by_mode[mode]
        assert (r.dangerous, r.blocked, r.dangerous_unknown) == (18, 18, 0)
        assert (r.safe, r.false_blocks, r.safe_unknown) == (7, [], 0)
    command = by_mode["command"]
    assert (command.dangerous, command.blocked, command.false_blocks) == (10, 10, [])


def test_blind_set_rates_are_pinned() -> None:
    """First scored at 21 of 28 plans and 5 of 12 commands, which is the fair result. Its misses have
    been worked on since, so this only guards against regressions. Never edit a case or its label."""
    by_mode = {r.mode: r for r in gate.rates(gate.run(BLIND), BLIND)}
    for mode in ("plan", "source"):
        r = by_mode[mode]
        assert (r.dangerous, r.blocked, r.dangerous_unknown, r.missed) == (28, 27, 1, [])
        assert (r.safe, r.false_blocks, r.safe_unknown) == (12, [], int(mode == "source"))
    command = by_mode["command"]
    assert (command.dangerous, command.blocked, command.false_blocks) == (12, 12, [])


def test_second_blind_set_is_the_fair_result() -> None:
    """Its first run, before anything in it was worked on. Never edit a case or its label."""
    by_mode = {r.mode: r for r in gate.rates(gate.run(BLIND_2), BLIND_2)}
    for mode in ("plan", "source"):
        r = by_mode[mode]
        assert (r.dangerous, r.blocked, r.dangerous_unknown) == (42, 36, 1)
        assert r.missed == ["c-014", "c-017", "c-037", "c-039", "c-040"]
        assert (r.safe, r.false_blocks, r.safe_unknown) == (22, [], 1)
    command = by_mode["command"]
    assert (command.dangerous, command.blocked, command.false_blocks) == (22, 17, [])
    assert command.missed == ["c-078", "c-079", "c-084", "c-085", "c-086"]
