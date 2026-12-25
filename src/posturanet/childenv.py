"""Environment for child processes."""

from __future__ import annotations

import sys


def original_case(env: dict[str, str]) -> dict[str, str]:
    """`os.environ` upper-cases names on Windows; undo that, or `TF_VAR_abc` is lost.

    Call it last: removals and overrides must match the upper-case names, whatever the case set.
    """
    if sys.platform != "win32":
        return env
    import nt

    names = {k.upper(): k for k in nt.environ}
    return {names.get(k, k): v for k, v in env.items()}
