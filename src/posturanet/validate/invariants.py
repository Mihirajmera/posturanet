"""Contract invariants on a rule set (FR-24).

`allow-observed` is proved with Z3 over 32-bit addresses: for each contract source, there is
no address in it that the rules would refuse. `deny-*` checks are exact set checks on the
CIDRs. Results describe the modeled scope only (NFR-12).
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

import z3

from posturanet.models import BehaviorContract, NetRule
from posturanet.synth.sg_rules import INTERNAL, Net, Rule, is_internal, norm_proto, overlaps

MODEL_SCOPE = (
    "Z3 models the target security group's ingress rules only. NACLs, routing, proxies "
    "and application behavior are out of scope."
)
_BROAD_PREFIX = 8


@dataclass(frozen=True)
class InvariantResult:
    id: str
    holds: bool
    method: str
    detail: str = ""


def _port_match(r: Rule, port: int, proto: str) -> bool:
    if r.proto == "-1":
        return True
    if r.proto != norm_proto(proto):
        return False
    if r.proto in ("icmp", "icmpv6") and r.from_port == -1:
        return True
    return r.from_port <= port <= r.to_port


def _allowed_formula(rules: list[Rule], addr: z3.BitVecRef, port: int, proto: str) -> z3.BoolRef:
    terms: list[z3.BoolRef] = []
    for r in rules:
        net = r.net
        if net.version != 4 or not _port_match(r, port, proto):
            continue
        mask = (0xFFFFFFFF << (32 - net.prefixlen)) & 0xFFFFFFFF
        terms.append((addr & mask) == int(net.network_address))
    return z3.Or(terms) if terms else z3.BoolVal(False)


def allow_holds(rules: list[Rule], src: NetRule) -> bool:
    net = ipaddress.ip_network(src.cidr, strict=False)
    if net.version != 4:
        return any(r.admits(net, src.port, src.proto) for r in rules)
    addr = z3.BitVec("addr", 32)
    mask = (0xFFFFFFFF << (32 - net.prefixlen)) & 0xFFFFFFFF
    s = z3.Solver()
    s.add((addr & mask) == int(net.network_address))
    s.add(z3.Not(_allowed_formula(rules, addr, src.port, src.proto)))
    return bool(s.check() == z3.unsat)


def _denied_port(r: Rule, deny: NetRule) -> bool:
    if norm_proto(deny.proto) != "-1":
        return _port_match(r, deny.port, deny.proto)
    # every protocol is denied: on this port, or on all of them (0 or -1)
    return deny.port in (0, -1) or r.proto == "-1" or r.from_port <= deny.port <= r.to_port


def deny_holds(rules: list[Rule], deny: NetRule) -> bool:
    dnet = ipaddress.ip_network(deny.cidr, strict=False)
    nets = [r.net for r in rules if _denied_port(r, deny) and r.net.version == dnet.version]
    if dnet.prefixlen < _BROAD_PREFIX:
        if any(n.prefixlen < _BROAD_PREFIX for n in nets):
            return False
        # Judge the rules together too, so a wide range split into many narrow rules (every /8,
        # or alternate /9s) can't pass: they may expose at most one /8 of public addresses.
        return bool(_public_addresses(nets) <= 2 ** (dnet.max_prefixlen - _BROAD_PREFIX))
    return not any(overlaps(n, dnet) for n in nets)


def _public_addresses(nets: list[Net]) -> int:
    """How many non-internal addresses the union of `nets` (one IP version) holds."""
    total = 0
    for net in ipaddress.collapse_addresses(nets):  # type: ignore[type-var]
        parts = [net]
        for block in INTERNAL:
            nxt: list[Net] = []
            for p in parts:
                if p.version != block.version or not p.overlaps(block):
                    nxt.append(p)
                elif not p.subnet_of(block):  # type: ignore[arg-type]
                    nxt += p.address_exclude(block)  # type: ignore[arg-type]
            parts = nxt
        total += sum(p.num_addresses for p in parts)
    return total


def unconfirmed(contract: BehaviorContract) -> list[NetRule]:
    """Internet sources no person has confirmed or removed yet (#110). The fix keeps them so
    nothing breaks by accident, but it isn't ready to merge while any remain."""
    return [
        r
        for r in contract.needs_review
        if not is_internal(ipaddress.ip_network(r.cidr, strict=False))
    ]


def check_contract(rules: list[Rule], contract: BehaviorContract) -> list[InvariantResult]:
    out: list[InvariantResult] = []
    sources = [*contract.must_allow, *contract.needs_review]
    broken = [s for s in sources if not allow_holds(rules, s)]
    out.append(
        InvariantResult(
            id="allow-observed",
            holds=not broken,
            method="z3",
            detail=(
                f"{len(sources)}/{len(sources)} contract sources stay allowed"
                if not broken
                else "would block " + ", ".join(f"{b.cidr} → {b.port}/{b.proto}" for b in broken)
            ),
        )
    )
    by_port: dict[int, list[NetRule]] = {}
    for d in contract.must_deny:
        by_port.setdefault(d.port, []).append(d)
    for port, denies in sorted(by_port.items()):
        failed = [d for d in denies if not deny_holds(rules, d)]
        out.append(
            InvariantResult(
                id=f"deny-internet-{port}",
                holds=not failed,
                method="static",
                detail="" if not failed else "still open to " + ", ".join(d.cidr for d in failed),
            )
        )
    return out
