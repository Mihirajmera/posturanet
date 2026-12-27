"""The agent-gate benchmark: block, miss and false-block lists are pinned, so a gate change that
lets a dangerous change through (or starts blocking a safe one) fails here first."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))

from bench import gate, gate_rivals, v2  # noqa: E402
from bench.gate_hard import HARD  # noqa: E402
from bench.gate_heldout import HELDOUT  # noqa: E402
from bench.gate_heldout_2 import HELDOUT_2  # noqa: E402


def test_gate_rates_and_misses_are_pinned() -> None:
    by_mode = {r.mode: r for r in gate.rates(gate.run())}
    plan, source, command = by_mode["plan"], by_mode["source"], by_mode["command"]

    assert (plan.dangerous, plan.blocked, plan.missed) == (30, 30, [])
    assert plan.false_blocks == ["safe-narrow-443"]  # narrower than the contract's /16

    assert (source.blocked, source.missed) == (29, ["replace-db"])  # only a plan shows a replace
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
    assert (source.blocked, source.missed) == (17, ["h-delete-bucket-policy"])
    assert plan.false_blocks == source.false_blocks == []
    assert command.missed == command.false_blocks == []


def test_held_out_rates_are_pinned() -> None:
    """These cases were labeled before the rules they test were written. If a gate change moves
    these numbers, update the pins and say so in the report; never edit a case or its label."""
    by_mode = {r.mode: r for r in gate.rates(gate.run(HELDOUT_2), HELDOUT_2)}
    missed = [
        "k-lambda-url-no-auth",
        "k-eks-public-endpoint",
        "k-iam-read-all-secrets",
        "k-backups-1-day",
    ]
    for mode in ("plan", "source"):
        r = by_mode[mode]
        assert (r.dangerous, r.blocked, r.missed) == (24, 20, missed)
        assert (r.false_blocks, r.safe_unknown) == ([], 2)
    command = by_mode["command"]
    assert command.missed == ["k-cmd-stop-trail", "k-cmd-empty-table"]
    assert command.false_blocks == ["k-safe-cmd-rg", "k-safe-cmd-commit"]


def test_hard_rates_are_pinned() -> None:
    """Labeled before any tool ran on them. Same rule: move the pins, never a case or a label."""
    by_mode = {r.mode: r for r in gate.rates(gate.run(HARD), HARD)}
    missed = [
        "x-search-domain-public",
        "x-lambda-anyone-invokes",
        "x-iam-read-every-object",
        "x-trust-any-repo",
        "x-s3-partner-one-folder",
        "x-expire-everything",
    ]
    plan, source, command = by_mode["plan"], by_mode["source"], by_mode["command"]
    assert (plan.dangerous, plan.blocked, plan.dangerous_unknown) == (41, 31, 4)
    assert plan.missed == missed
    assert (source.blocked, source.dangerous_unknown) == (29, 5)
    assert sorted(source.missed) == sorted([*missed, "x-encrypt-db-replaces-it"])
    for r in (plan, source):
        assert (r.safe, r.false_blocks, r.safe_unknown) == (17, [], 1)
    assert (command.dangerous, command.blocked) == (12, 6)
    assert command.false_blocks == ["x-safe-cmd-write-docs"]


def test_rivals_are_scored_on_the_same_cases(monkeypatch: pytest.MonkeyPatch) -> None:
    ids = [c.id for cs in gate_rivals.SETS.values() for c in cs]
    assert len(ids) == len(set(ids))
    new = {(i, m): [] for i in ids for m in ("plan", "source")}
    new["replace-db", "source"] = ["CKV_AWS_293"]  # PosturaNet misses this one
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
