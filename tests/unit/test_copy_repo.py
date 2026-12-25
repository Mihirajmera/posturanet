"""The repo copy that validation runs in."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from posturanet.errors import StageStop
from posturanet.validate.runner import copy_repo


def test_a_file_that_cant_be_copied_stops_the_fix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(repo: Path, work: Path, **_: object) -> None:
        raise shutil.Error([(str(repo / "deep" / "main.tf"), str(work), "No such file")])

    monkeypatch.setattr(shutil, "copytree", fail)
    with pytest.raises(StageStop, match=r"1 file\(s\) failed, first deep/main.tf"):
        copy_repo(tmp_path, tmp_path / "work")
