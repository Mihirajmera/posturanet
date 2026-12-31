"""The sandbox's live check: masks account ids, keeps no plan, and stops without the right role."""

from __future__ import annotations

import runpy
from pathlib import Path
from typing import Any

import pytest

SCRIPT = Path(__file__).parents[2] / "sandbox" / "live_check.py"
ROLE = "arn:aws:sts::123456789012:assumed-role/posturanet-sandbox-readonly/x"


def _main(monkeypatch: pytest.MonkeyPatch, cwd: Path, role: str, fix_exit: int = 3) -> int:
    main = runpy.run_path(str(SCRIPT))["main"]

    def run(command: list[str]) -> tuple[int, str]:
        if command[0] == "aws":
            return 0, role
        if command[1] == "output":
            return 0, "sg-0a1"
        if command[1] == "show":
            return 0, '{"secret": "value"}'
        return (fix_exit if command[1] == "fix" else 0), "account 123456789012"

    monkeypatch.setitem(main.__globals__, "_run", run)
    monkeypatch.chdir(cwd)
    result: Any = main()
    return int(result)


def test_results_are_masked_and_the_plan_is_not_kept(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    assert _main(monkeypatch, tmp_path, ROLE) == 0
    saved = [p.read_text(encoding="utf-8") for p in tmp_path.rglob("*.txt")]
    assert len(saved) == 6
    assert not any("123456789012" in t or "secret" in t for t in saved)
    assert not (tmp_path / "live-check.json").exists()


def test_an_unexpected_exit_fails(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    assert _main(monkeypatch, tmp_path, ROLE, fix_exit=10) == 1


def test_another_role_stops(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    assert _main(monkeypatch, tmp_path, "arn:aws:iam::123456789012:user/admin") == 2
    assert not list(tmp_path.iterdir())
