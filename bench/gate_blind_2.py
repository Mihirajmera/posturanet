"""The second blind set for the agent gate: 100 cases in `gate_blind_2.json`.

Written and labeled by a separate AI agent like the first (`gate_blind.py`), which says what that is
worth. The author was asked not to describe the cases, and they were committed after the rules and
before any tool ran on them. Its first run, in `gate-blind-2-rivals.json`, is the fair result. The
misses have been worked on since, so it is a development set now. Never edit a case or its label.
"""

from __future__ import annotations

import json
from pathlib import Path

from bench.gate import GateCase
from bench.gate_blind import _case

_DATA = json.loads(Path(__file__).with_name("gate_blind_2.json").read_text(encoding="utf-8"))
BLIND_2: list[GateCase] = [_case(c) for c in _DATA]
