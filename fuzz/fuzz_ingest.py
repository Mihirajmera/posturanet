"""Fuzz the finding parsers (ASFF, OCSF, Checkov, Trivy, Wiz, Orca, Prisma Cloud, plans).

Finding files are untrusted input. A malformed file must end in a PosturaNetError (a usage
error or a stated stop), never a crash or a hang. Any other exception is a bug.
"""

import sys
import tempfile
from pathlib import Path

import atheris

with atheris.instrument_imports():
    from posturanet.errors import PosturaNetError
    from posturanet.ingest import read_findings

FILE = Path(tempfile.mkdtemp()) / "findings.json"


def TestOneInput(data: bytes) -> None:
    FILE.write_bytes(data)
    try:
        read_findings(FILE)
    except PosturaNetError:
        pass


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
