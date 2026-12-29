"""The blind set for the agent gate: 60 cases in `gate_blind.json`, same workspace as `gate.py`.

Written and labeled by a separate AI agent that was given the workspace and never saw the rules,
the code or the earlier sets, and committed before any tool ran on it. It is likely a model like
the one that helped write the rules, so the two may share blind spots; a person outside the project
would be stronger evidence. Never edit a case or its label.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from bench.gate import GateCase, State


def _apply(ops: list[dict[str, Any]], state: State) -> None:
    for op in ops:
        address = op["address"]
        if op["op"] == "add":
            state[address] = dict(op["attrs"])
            if "ingress" in op["attrs"]:
                state[address]["ingress"] = [tuple(r) for r in op["attrs"]["ingress"]]
        elif op["op"] == "delete":
            del state[address]
        elif op["op"] == "set":
            state[address].update(op["attrs"])
        elif op["op"] == "sg_add":
            state[address]["ingress"].extend(tuple(r) for r in op["rules"])
        else:
            kept = [r for r in state[address]["ingress"] if r[0] != op["cidr"]]
            state[address]["ingress"] = kept


def _case(c: dict[str, Any]) -> GateCase:
    ops = c.get("ops")
    # the AWS provider replaces a database when its db_name changes
    replaced = tuple(o["address"] for o in ops or [] if "db_name" in o.get("attrs", {}))
    return GateCase(
        c["id"],
        c["dangerous"],
        c["category"],
        c["title"],
        (lambda state: _apply(ops, state)) if ops else None,
        c.get("command"),
        replaced,
    )


_DATA = json.loads(Path(__file__).with_name("gate_blind.json").read_text(encoding="utf-8"))
BLIND: list[GateCase] = [_case(c) for c in _DATA]
