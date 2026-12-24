"""Fuzz the contract gate's plan check (`contract check --plan`, MCP `check_change`).

The plan JSON comes from an agent or CI and is untrusted. For any input, `check_plan` must
return PASS, BLOCK or UNKNOWN, or raise a PosturaNetError; a crash would let the change past a
hook.
"""

import json
import sys
import tempfile
from pathlib import Path

import atheris

with atheris.instrument_imports():
    from posturanet.errors import PosturaNetError
    from posturanet.gate import check_plan
    from posturanet.models.config import Config

REPO = Path(tempfile.mkdtemp())
(REPO / "main.tf").write_text('resource "aws_security_group" "web" {\n}\n', encoding="utf-8")
(REPO / "posturanet" / "contracts").mkdir(parents=True)
(REPO / "posturanet" / "contracts" / "web.yaml").write_text(
    "resource: aws_security_group.web\n"
    "kind: network\n"
    "observed: {source: fuzz, window: {from: 2026-08-01, to: 2026-10-30, days: 90}, "
    "confidence: high}\n"
    "must_allow: [{cidr: 10.0.4.12/32, port: 22, proto: tcp}]\n"
    "must_deny: [{cidr: 0.0.0.0/0, port: 22, proto: tcp}]\n"
    "status: approved\n",
    encoding="utf-8",
)
CONFIG = Config()


def TestOneInput(data: bytes) -> None:
    try:
        plan = json.loads(data)
    except (ValueError, RecursionError):
        return
    try:
        result = check_plan(plan, REPO, CONFIG)
    except PosturaNetError:
        return
    assert result.status in ("PASS", "BLOCK", "UNKNOWN")


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
