"""Fuzz the HCL index and the literal readers the gate and the fixes rely on.

Repository code is untrusted input (a pull request can hold anything). The readers must
return a value or raise `Unsupported` / a PosturaNetError, never crash or hang.
"""

import sys
import tempfile
from pathlib import Path

import atheris

with atheris.instrument_imports():
    from posturanet.configfix.hcl_attrs import Unsupported, lookup
    from posturanet.errors import PosturaNetError
    from posturanet.locate.hcl_index import find_module_source, find_resource_block
    from posturanet.synth.sg_rules import parse_security_group

DIR = Path(tempfile.mkdtemp())
FILE = DIR / "main.tf"
PATHS = ["ingress", "cidr_blocks", "policy", "bucket", "ingress.from_port", "a.b.c"]


def TestOneInput(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    path = PATHS[fdp.ConsumeIntInRange(0, len(PATHS) - 1)]
    # Start inside the block, or almost no input would reach the attribute readers.
    text = 'resource "aws_security_group" "x" {\n' + fdp.ConsumeUnicodeNoSurrogates(8192)
    FILE.write_text(text, encoding="utf-8")
    try:
        block = find_resource_block(DIR, "aws_security_group", "x")
        find_module_source(DIR, "x")
        if block is not None:
            lookup(text, block.line, path)
            parse_security_group(
                FILE, block.line, "aws_security_group", "x", separate_rules_ok=True
            )
    except (Unsupported, PosturaNetError):
        pass


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
