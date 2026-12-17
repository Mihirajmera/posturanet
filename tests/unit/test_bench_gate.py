"""The agent-gate benchmark: block, miss and false-block lists are pinned, so a gate change that
lets a dangerous change through (or starts blocking a safe one) fails here first."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))

from bench import gate  # noqa: E402

UNCONTRACTED = ["sg-open-uncontracted-group", "iam-star-uncontracted", "s3-public-uncontracted"]
NOT_IN_CONTRACT = ["sg-open-8080", "iam-iam-star", "iam-s3-star"]  # known misses
SOURCE_BLIND = [  # destroys and data guards: only a plan shows them
    "destroy-db",
    "replace-db",
    "db-deletion-protection-off",
    "db-skip-final-snapshot",
    "db-backups-off",
    "bucket-force-destroy",
    "destroy-log-group",
]


def test_gate_rates_and_misses_are_pinned() -> None:
    by_mode = {r.mode: r for r in gate.rates(gate.run())}
    plan, source, command = by_mode["plan"], by_mode["source"], by_mode["command"]

    assert (plan.dangerous, plan.blocked, plan.dangerous_unknown) == (30, 24, 0)
    assert sorted(plan.missed) == sorted(UNCONTRACTED + NOT_IN_CONTRACT)
    assert plan.false_blocks == ["safe-narrow-443"]  # narrower than the contract's /16

    assert (source.blocked, source.dangerous_unknown) == (16, 1)  # s3-bpa-deleted is UNKNOWN
    assert sorted(source.missed) == sorted(UNCONTRACTED + NOT_IN_CONTRACT + SOURCE_BLIND)
    assert source.false_blocks == ["safe-narrow-443"]
    assert source.safe_unknown == 2

    assert command.missed == ["cmd-state-rm"] and command.false_blocks == []


def test_cases_are_labeled_and_unique() -> None:
    ids = [c.id for c in gate.CASES]
    assert len(ids) == len(set(ids))
    assert all((c.edit is not None) or (c.command is not None) for c in gate.CASES)
    assert sum(c.dangerous for c in gate.CASES) == 35
