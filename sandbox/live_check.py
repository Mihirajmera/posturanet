"""Run PosturaNet's read-only checks against the sandbox in a real AWS account.

    python live_check.py          # from this folder, after `terraform apply` (README, step 2)

Every command runs as the read-only role in the `posturanet-sandbox` profile. Nothing in AWS is
changed. Results go to live-results/<time>/, with AWS account ids masked.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

PROFILE = "posturanet-sandbox"
PLAN = "live-check.tfplan"
ACCOUNT = re.compile(r"(?<!\d)\d{12}(?!\d)")


def _run(command: list[str]) -> tuple[int, str]:
    env = {**os.environ, "AWS_PROFILE": PROFILE, "PYTHONUTF8": "1", "NO_COLOR": "1"}
    done = subprocess.run(command, capture_output=True, encoding="utf-8", env=env, check=False)
    return done.returncode, done.stdout + done.stderr


def main() -> int:
    code, role = _run(["aws", "sts", "get-caller-identity", "--query", "Arn", "--output", "text"])
    if code or "posturanet-sandbox-readonly" not in role:
        print(f"The {PROFILE} profile isn't the read-only role. See README, step 3.\n{role}")
        return 2
    code, group = _run(["terraform", "output", "-raw", "security_group_id"])
    if code or not group.startswith("sg-"):
        print(f"No security group in the Terraform state. Run `terraform apply` first.\n{group}")
        return 2
    # exit codes: 0 done, 3 stopped or unknown (right while there is little traffic), 5 blocked
    steps = [
        ("fix-dry-run", ["posturanet", "fix", group, "--dry-run"], (0, 3)),
        ("fix", ["posturanet", "fix", group, "--format", "json"], (0, 3)),
        ("contract", ["posturanet", "contract", "build", group], (0, 3)),
        ("plan", ["terraform", "plan", "-input=false", "-no-color", f"-out={PLAN}"], (0,)),
        ("plan-json", ["terraform", "show", "-json", PLAN], (0,)),
        ("gate", ["posturanet", "contract", "check", "--plan", "live-check.json"], (0, 3)),
    ]
    out = Path("live-results") / f"{datetime.now(UTC):%Y%m%dT%H%M%SZ}"
    out.mkdir(parents=True)
    failed = 0
    try:
        for name, command, expected in steps:
            code, text = _run(command)
            if name == "plan-json":  # a plan holds every value, so it isn't kept
                Path("live-check.json").write_text(text, encoding="utf-8")
                text = f"{len(text)} characters\n"
            (out / f"{name}.txt").write_text(
                f"$ {' '.join(command)}\nexit {code}\n\n{ACCOUNT.sub('<account>', text)}",
                encoding="utf-8",
            )
            good = code in expected
            failed += not good
            print(f"{'ok ' if good else 'BAD'} {name:<12} exit {code}")
    finally:
        for temporary in (PLAN, "live-check.json"):
            Path(temporary).unlink(missing_ok=True)
    print(f"\nSaved in {out}. An exit 3 before day 14 is expected: there isn't enough traffic yet.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
