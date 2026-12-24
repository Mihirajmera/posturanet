"""Windows: redirected output and the environment child processes get."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

FIX = Path(__file__).resolve().parents[1] / "fixtures"
FIX_ARGS = [
    "fix", str(FIX / "findings" / "sg_ssh_open.json"), "--dry-run",
    "--repo", str(FIX / "tf" / "basic"),
    "--evidence-file", str(FIX / "flows" / "bastion_90d.json"),
]  # fmt: skip


def _redirected(*args: str) -> bytes:
    # cp1252 is what Windows picks for a pipe; forcing it reproduces #111 on every OS.
    env = {**os.environ, "PYTHONUTF8": "0", "PYTHONIOENCODING": "cp1252"}
    proc = subprocess.run(
        [sys.executable, "-m", "posturanet", *args], env=env, capture_output=True, check=False
    )
    assert proc.returncode == 0, proc.stderr.decode(errors="replace")
    return proc.stdout


def test_redirected_json_is_utf8() -> None:
    out = _redirected(*FIX_ARGS, "--format", "json").decode("utf-8")
    assert "→" in out
    assert json.loads(out)["result"] == "DRY RUN"


def test_redirected_text_stays_ascii() -> None:
    assert _redirected(*FIX_ARGS).isascii()


# Runs in its own process: Python reads the original names only at startup.
CHILD_ENV = """
import json, subprocess, sys
from pathlib import Path
from posturanet.cdk.app import SubprocessCdk
from posturanet.validate.tf import SubprocessTerraform

seen = []
def run(args, *, env, **kw):
    seen.append(env)
    return subprocess.CompletedProcess(args, 0, "", "")
subprocess.run = run
SubprocessTerraform(sys.executable).validate(Path("."))
SubprocessCdk(sys.executable).synth(Path("."), Path("out"))
print(json.dumps(seen))
"""


@pytest.mark.skipif(sys.platform != "win32", reason="only Windows upper-cases names")
def test_child_processes_get_original_variable_names() -> None:
    env = {k: v for k, v in os.environ.items() if not k.startswith(("AWS_", "TF_"))}
    env |= {"TF_VAR_abc": "x", "tf_input": "1", "aws_access_key_id": "k", "aws_config_file": "c"}
    proc = subprocess.run(
        [sys.executable, "-c", CHILD_ENV], env=env, capture_output=True, text=True, check=True
    )
    tf, cdk = json.loads(proc.stdout)
    assert tf["TF_VAR_abc"] == cdk["TF_VAR_abc"] == "x"
    for child in (tf, cdk):
        assert len({k.upper() for k in child}) == len(child), "no name twice in different cases"
    tf, cdk = ({k.upper(): v for k, v in child.items()} for child in (tf, cdk))
    assert (tf["TF_IN_AUTOMATION"], tf["TF_INPUT"], tf["CHECKPOINT_DISABLE"]) == ("1", "0", "1")
    assert "AWS_ACCESS_KEY_ID" not in cdk
    assert cdk["AWS_CONFIG_FILE"].endswith("no-aws-config")
