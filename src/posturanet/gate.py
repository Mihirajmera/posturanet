"""Check a change against the behavior contracts in the repo (US-4, US-7, MCP check_change).

Read-only. A change that would break a contract is BLOCK; one PosturaNet can't judge
(computed at apply, non-literal HCL, remote module, unevaluated conditions) is UNKNOWN, never
PASS. Three contract kinds:
- `network` (security groups): must_allow sources stay allowed, must_deny stays denied.
- `s3_public` (S3 Block Public Access): the buckets stay non-public and must_keep requesters
  keep access (`s3fix/gate.py`).
- `iam` (customer-managed policies): must_allow actions stay allowed and must_remove wildcards
  stay out (`iamfix/gate.py`).

Two inputs:
- `check_plan`: `terraform show -json` output. Exact, needs a plan (and so AWS read access).
- `check_source`: the HCL in the working tree. Offline and fast, for editor and agent hooks;
  only literal values can be judged, everything else is UNKNOWN. CloudFormation contracts are
  judged from the template; CDK contracts from the synthesized template (`cdk.assembly`, or
  `cdk synth --no-lookups` with no AWS credentials); Pulumi contracts from the program's
  literals, mapped through `pulumi.stack_export`.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterator
from contextlib import ExitStack
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ValidationError
from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from posturanet import cdk, cfn, destructive, exposure, pulumi, source_diff
from posturanet.cfn import template as cfn_template
from posturanet.cfn.params import Scope
from posturanet.configfix.hcl_attrs import ABSENT, BLOCK, Unsupported, lookup
from posturanet.errors import PosturaNetError, StageStop, UsageError
from posturanet.iamfix import attach
from posturanet.iamfix import gate as iam_gate
from posturanet.iamfix.doc import policy_json
from posturanet.locate.hcl_index import (
    count_resource_blocks,
    find_module_source,
    find_resource_block,
    is_local_source,
)
from posturanet.locate.modules import (
    Header,
    Instance,
    Target,
    Tree,
    attr_expr,
    bare,
    block_text,
    join,
    read_tree,
    split,
)
from posturanet.models import BehaviorContract, Config, NetRule
from posturanet.models.iam import IamContract
from posturanet.models.s3 import S3Contract
from posturanet.s3fix import FLAG_NAMES
from posturanet.s3fix import gate as s3_gate
from posturanet.synth.rule_resources import (
    AWSCC_RULE_TYPE,
    RULE_TYPES,
    RULE_VALUES,
    SG_TYPE,
    group_id,
    rule_side,
    some,
    source_rules,
)
from posturanet.synth.sg_rules import (
    Rule,
    canonical,
    is_internal,
    norm_proto,
    parse_security_group,
    rules_from_state,
)
from posturanet.validate.invariants import allow_holds, deny_holds, unconfirmed
from posturanet.validate.plan_scope import planned_rules, resource_change

GateStatus = Literal["PASS", "BLOCK", "UNKNOWN"]
_AWSCC_NAMES = {
    "group_id": "security_group_id",
    "cidr_ip": "cidr_ipv4",
    "cidr_ipv_6": "cidr_ipv6",
    "source_prefix_list_id": "prefix_list_id",
}
# A change to a prefix list can open a group that references it without touching the group.
PREFIX_LIST_TYPES = ("aws_ec2_managed_prefix_list", "aws_ec2_managed_prefix_list_entry")
IAM_TYPE = "aws_iam_policy"
AnyContract = BehaviorContract | S3Contract | IamContract


@dataclass
class Violation:
    message: str
    contract_line: int | None = None  # 1-based line in the contract file


@dataclass
class ContractResult:
    address: str
    contract_file: str
    status: GateStatus
    reasons: list[str] = field(default_factory=list)
    violations: list[Violation] = field(default_factory=list)
    source_file: str | None = None  # repo-relative .tf file holding the changed resource
    source_line: int | None = None
    subject: str = "ingress"  # what changed: ingress, policy, public access block
    live: str | None = None  # Pro `contract live`: the deployed resource that was read
    rule: Literal["contract", "destructive", "exposure"] = "contract"
    fix: str | None = None  # what to do on BLOCK, when it isn't "fix the change or the contract"

    @property
    def caused_by(self) -> str | None:
        if self.live is not None:
            return f"live {self.subject} on {self.live}"
        if self.source_file is None:
            return None
        where = f"{self.source_file}:{self.source_line}" if self.source_line else self.source_file
        return f"planned {self.subject} in {where}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "address": self.address,
            "contract_file": self.contract_file,
            "status": self.status,
            "reasons": self.reasons,
            "violations": [v.__dict__ for v in self.violations],
            "source_file": self.source_file,
            "source_line": self.source_line,
            "rule": self.rule,
            **({"live": self.live} if self.live is not None else {}),
        }


@dataclass
class GateResult:
    status: GateStatus
    results: list[ContractResult]
    mode: Literal["plan", "source", "live"] = "plan"

    @property
    def summary(self) -> str:
        broken = [r for r in self.results if r.status == "BLOCK"]
        n = len(broken) or len(self.results)
        s = "s" * (n != 1)
        if self.mode == "live":
            if broken:
                verb = "breaks its contract" if n == 1 else "break their contracts"
                return f"BLOCK · {n} live resource{s} {verb}"
            if self.status == "UNKNOWN":
                return "UNKNOWN · some live resources can't be read or judged"
            return f"PASS · {n} contract{s} checked against the live resources"
        if broken:
            return f"BLOCK · this change would {_broken_text(broken)}"
        if self.status == "UNKNOWN":
            what = "until apply" if self.mode == "plan" else "from the source alone"
            return f"UNKNOWN · some planned changes can't be judged {what}"
        n = len(self.results)
        return f"PASS · {n} contract{'s' * (n != 1)} checked"

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "mode": self.mode,
            "summary": self.summary,
            "results": [r.to_dict() for r in self.results],
        }


def _broken_text(broken: list[ContractResult]) -> str:
    parts = []
    kinds = [
        ("contract", "contract", "break"),
        ("destructive", "resource", "destroy"),
        ("exposure", "resource", "open up"),
    ]
    for rule, noun, verb in kinds:
        n = sum(r.rule == rule for r in broken)
        if n:
            parts.append(f"{verb} {n} {noun}{'s' * (n != 1)}")
    return " and ".join(parts)


def _overall(results: list[ContractResult]) -> GateStatus:
    if any(r.status == "BLOCK" for r in results):
        return "BLOCK"
    if any(r.status == "UNKNOWN" for r in results):
        return "UNKNOWN"
    return "PASS"


# --- contracts of every kind


@dataclass
class _Loaded:
    contract: AnyContract
    rel: str
    text: str


def _load(path: Path, repo: Path) -> _Loaded | None:
    if not path.is_file():
        return None
    models: dict[str, type[BaseModel]] = {"s3_public": S3Contract, "iam": IamContract}
    try:
        text = path.read_text(encoding="utf-8")
        data = YAML(typ="safe").load(text)
        kind = data.get("kind", "network") if isinstance(data, dict) else "network"
        contract = models.get(kind, BehaviorContract).model_validate(data)
    except (YAMLError, ValidationError, UnicodeDecodeError, RecursionError) as exc:
        raise StageStop(
            "contract",
            f"contract {path.name} is invalid",
            ["fix the YAML by hand, or delete it to regenerate a draft"],
            why=str(exc).splitlines()[0],
        ) from exc
    assert isinstance(contract, BehaviorContract | S3Contract | IamContract)
    return _Loaded(contract, path.relative_to(repo).as_posix(), text)


def _all_contracts(repo: Path, config: Config) -> list[_Loaded]:
    directory = repo / config.contracts.dir
    if not directory.is_dir():
        return []
    paths = sorted([*directory.glob("*.yaml"), *directory.glob("*.yml")])
    return [c for p in paths if (c := _load(p, repo)) is not None]


def _line_of(text: str, needle: str) -> int | None:
    for i, line in enumerate(text.splitlines(), start=1):
        if needle and needle in line and not line.lstrip().startswith("#"):
            return i
    return None


def _finish(
    result: ContractResult,
    loaded: _Loaded,
    violations: list[str],
    unknowns: list[str],
    needles: list[str],
) -> ContractResult:
    for i, msg in enumerate(violations):
        needle = needles[i] if i < len(needles) else ""
        result.violations.append(Violation(msg, _line_of(loaded.text, needle)))
    result.reasons = [*(v.message for v in result.violations), *unknowns]
    result.status = "BLOCK" if result.violations else "UNKNOWN" if unknowns else "PASS"
    return result


# --- security groups (kind network)


def _rule_line(lines: list[str], section: str, rule: NetRule) -> int | None:
    """Line of `rule` inside `section:` of the contract YAML, for annotations (US-4 AC2)."""
    inside = False
    cidr = re.compile(rf"cidr:\s*['\"]?{re.escape(rule.cidr)}['\"]?\s*[,}}]")
    port = re.compile(rf"port:\s*{rule.port}\b")
    for i, line in enumerate(lines, start=1):
        if re.match(r"^[A-Za-z_]+:", line):
            inside = line.startswith(f"{section}:")
            continue
        if inside and cidr.search(line) and port.search(line):
            return i
    return None


def _judge(
    result: ContractResult, contract: BehaviorContract, rules: list[Rule], text: str
) -> ContractResult:
    lines = text.splitlines()
    draft = "" if contract.status == "approved" else " (draft contract)"
    for section, src in [
        *(("must_allow", s) for s in contract.must_allow),
        *(("needs_review", s) for s in contract.needs_review),
    ]:
        if not allow_holds(rules, src):
            who = f" ({src.owner})" if src.owner else ""
            msg = f"breaks must_allow: {src.cidr} → {src.port}/{src.proto}{who}{draft}"
            result.violations.append(Violation(msg, _rule_line(lines, section, src)))
    for d in contract.must_deny:
        if not deny_holds(rules, d):
            msg = f"breaks must_deny: {d.cidr} → {d.port}/{d.proto} is allowed{draft}"
            result.violations.append(Violation(msg, _rule_line(lines, "must_deny", d)))
    waiting = _waiting(contract, result.contract_file)
    result.reasons = [*(v.message for v in result.violations), *waiting]
    result.status = "BLOCK" if result.violations else "UNKNOWN" if waiting else "PASS"
    return result


def _waiting(contract: BehaviorContract, contract_file: str) -> list[str]:
    return [
        f"nobody has confirmed the internet source {r.cidr} → {r.port}/{r.proto}: move it to "
        f"must_allow with an owner, or delete it from {contract_file} and from the fix"
        for r in unconfirmed(contract)
    ]


def _changed(rc: dict[str, Any]) -> bool:
    actions = rc.get("change", {}).get("actions", [])
    return rc.get("mode", "managed") == "managed" and actions not in (["no-op"], ["read"])


def _deletes(rc: dict[str, Any]) -> bool:
    return "delete" in rc.get("change", {}).get("actions", [])


def _guarded(loaded: _Loaded, judge: Callable[[], ContractResult | None]) -> ContractResult | None:
    """Run one contract's check; an input the code didn't expect is UNKNOWN, never a crash
    (a crashed hook lets the edit through, which would be a silent PASS)."""
    try:
        return judge()
    except PosturaNetError:
        raise
    except Exception as exc:  # noqa: BLE001 (fail closed on any unexpected input)
        why = f"{type(exc).__name__}: {exc}"
        why = why if len(why) <= 160 else why[:157] + "..."
        reason = f"PosturaNet couldn't read this change ({why}); check it by hand"
        return ContractResult(loaded.contract.resource, loaded.rel, "UNKNOWN", [reason])


def check_plan(plan: dict[str, Any], repo: Path, config: Config) -> GateResult:
    raw = plan.get("resource_changes", []) if isinstance(plan, dict) else None
    if not isinstance(raw, list) or not all(
        isinstance(rc, dict) and isinstance(rc.get("change", {}), dict) for rc in raw
    ):
        raise UsageError("the plan isn't `terraform show -json` output (no resource_changes list)")
    if "resource_changes" not in plan and "planned_values" not in plan:  # state JSON, or {}
        raise UsageError("this JSON isn't a plan; use `terraform show -json <plan file>`")
    contracts = _all_contracts(repo, config)
    changes = [_from_awscc(rc) for rc in raw if _changed(rc)]
    by_address = {str(rc.get("address")): rc for rc in changes}
    results: list[ContractResult] = []
    for key, why in (
        ("errored", "terraform reported an error while planning, so the plan is incomplete"),
        ("deferred_changes", "the plan defers some changes to a later apply; they aren't in it"),
    ):
        if plan.get(key):
            results.append(ContractResult("plan", "", "UNKNOWN", [why]))

    def one(loaded: _Loaded) -> ContractResult | None:
        c = loaded.contract
        if isinstance(c, BehaviorContract):
            rc = by_address.get(c.resource)
            res = None
            if rc is not None and rc.get("type") == SG_TYPE:
                res = _plan_sg(rc, loaded, repo, config)
            return _plan_sg_rules(plan, changes, loaded, res, repo, config)
        if isinstance(c, IamContract):
            rc = by_address.get(c.resource)
            res = None
            if rc is not None and rc.get("type") == IAM_TYPE:
                res = _plan_iam(rc, loaded, repo, config)
            return _plan_attached(plan, changes, loaded, res)
        return _plan_s3(plan, changes, loaded, repo, config)

    # A moved resource (moved block, count, for_each) keeps its contract at the new address (#104).
    moved = {
        str(rc["previous_address"]): str(rc.get("address"))
        for rc in raw
        if rc.get("previous_address")
    }
    present = {str(rc.get("address")) for rc in raw}
    for loaded in contracts:
        old = loaded.contract.resource
        stays = old not in moved or old in present
        if stays and (res := _guarded(loaded, partial(one, loaded))) is not None:
            results.append(res)
        if new := moved.get(old):
            there = _at(loaded, new)
            res = _guarded(there, partial(one, there)) or ContractResult(new, loaded.rel, "PASS")
            results.append(_moved(res, old, new))
    covered: dict[str, AnyContract] = {x.contract.resource: x.contract for x in contracts}
    for rc in changes:  # a separate rule counts as its group's
        if rc.get("type") in RULE_TYPES:
            for ref in _config_refs(plan, str(rc.get("address"))):
                group = covered.get(ref) or covered.get(ref.rsplit(".", 1)[0])
                if group is not None:
                    covered[str(rc.get("address"))] = group
    accounts = _contract_accounts(contracts) | exposure.plan_accounts(plan)
    for res in _judge_change(changes, config, covered, results, "plan", accounts):
        _located(res, repo, config, res.address)
        results.append(res)
    return GateResult(_overall(results), results, "plan")


def _judge_change(
    changes: list[dict[str, Any]],
    config: Config,
    contracts: dict[str, AnyContract],
    already: list[ContractResult],
    what: str,
    accounts: set[str],
) -> list[ContractResult]:
    """The rules that need no contract: destroyed data (FR-55) and newly opened access (FR-61)."""
    c = config.contracts
    found: list[ContractResult] = []
    try:
        if c.destructive:
            found += destructive.judge_plan(changes, c.allow_destroy)
        if c.exposure:
            blocked = {r.address for r in already if r.status == "BLOCK"}
            opened = exposure.judge_plan(changes, c.allow_exposure, contracts, accounts)
            found += [r for r in opened if r.address not in blocked]  # its contract says it
    except Exception as exc:  # noqa: BLE001 (fail closed on a malformed change)
        why = f"PosturaNet couldn't read the {what}'s changes ({type(exc).__name__})"
        found.append(ContractResult(what, destructive.CONFIG_FILE, "UNKNOWN", [why]))
    return found


def _at(loaded: _Loaded, address: str) -> _Loaded:
    contract = loaded.contract.model_copy(update={"resource": address})
    return _Loaded(contract, loaded.rel, loaded.text)


def _moved(result: ContractResult, old: str, new: str) -> ContractResult:
    """Never PASS until the contract names the new address: later changes would miss it."""
    result.reasons.append(
        f"{old} moves to {new}; set `resource: {new}` in {result.contract_file} in this change"
    )
    if result.status == "PASS":
        result.status = "UNKNOWN"
    return result


def _located(result: ContractResult, repo: Path, config: Config, address: str) -> None:
    block = _source_block(repo, config, address)
    if isinstance(block, tuple):
        result.source_file, result.source_line = block


def _plan_sg(rc: dict[str, Any], loaded: _Loaded, repo: Path, config: Config) -> ContractResult:
    assert isinstance(loaded.contract, BehaviorContract)
    address = str(rc.get("address"))
    result = ContractResult(address, loaded.rel, "PASS")
    _located(result, repo, config, address)
    if _deletes(rc):
        result.status = "BLOCK"
        result.violations = [Violation("the plan deletes or replaces this group")]
        result.reasons = [v.message for v in result.violations]
        return result
    rules = planned_rules(rc, "after")
    if rules is None:
        result.status = "UNKNOWN"
        result.reasons = ["planned ingress is unknown until apply"]
        return result
    result = _judge(result, loaded.contract, rules, loaded.text)
    for entry in (rc.get("change", {}).get("after") or {}).get("ingress") or []:
        if isinstance(entry, dict) and entry.get("prefix_list_ids"):
            opens = _prefix_list_opens(loaded.contract, entry, "protocol")
            if opens:
                result.reasons.append(_prefix_list_reason(address, opens[0]))
    if result.status == "PASS" and result.reasons:
        result.status = "UNKNOWN"
    return result


def _prefix_list_opens(c: BehaviorContract, v: dict[str, Any], proto_key: str) -> list[NetRule]:
    """The must_deny rules a prefix-list rule could break: its entries aren't in the change, so
    judge it as if it held the whole internet."""
    proto = v.get(proto_key)
    every = proto is not None and norm_proto(proto) == "-1"
    entry = {
        "cidr_blocks": ["0.0.0.0/0"],
        "ipv6_cidr_blocks": ["::/0"],
        "from_port": -1 if every else v.get("from_port"),
        "to_port": -1 if every else v.get("to_port"),
        "protocol": proto,
    }
    phantom = rules_from_state([entry])
    if not phantom:  # ports or protocol not readable: assume the worst
        return list(c.must_deny)
    return [d for d in c.must_deny if not deny_holds(phantom, d)]


def _prefix_list_reason(where: str, d: NetRule) -> str:
    return (
        f"{where} allows a prefix list on {d.port}/{d.proto}; its entries aren't in this "
        "change, so check they don't include the internet"
    )


def _from_awscc(rc: dict[str, Any]) -> dict[str, Any]:
    """A Cloud Control ingress rule or bucket policy as the `aws` resource it equals."""
    if rc.get("type") == AWSCC_BUCKET_POLICY:
        change = dict(rc.get("change", {}))
        for side in ("before", "after", "after_unknown"):
            if isinstance(change.get(side), dict):
                doc = change[side].get("policy_document")
                text = json.dumps(doc) if isinstance(doc, dict) else doc
                change[side] = {**change[side], "policy": text}
        return {**rc, "type": s3_gate.POLICY_TYPE, "change": change}
    if rc.get("type") != AWSCC_RULE_TYPE:
        return rc
    change = dict(rc.get("change", {}))
    for side in ("before", "after", "after_unknown"):
        if isinstance(change.get(side), dict):
            change[side] = {_AWSCC_NAMES.get(k, k): v for k, v in change[side].items()}
    return {**rc, "type": RULE_TYPES[0], "change": change}


def _config_refs(
    plan: dict[str, Any], address: str, attrs: tuple[str, ...] = ("security_group_id", "group_id")
) -> list[str]:
    """What `attrs` (which group or bucket) of a resource's config refer to, as addresses from
    the root module. Module variables and outputs are followed to what they stand for."""
    path, local = split(address)
    module = _config_module(plan, path)
    for r in (module or {}).get("resources", []):
        if r.get("address") == local:
            exprs = r.get("expressions") or {}
            return [x for a in attrs for x in _absolute(plan, path, exprs.get(a), 0)]
    return []


def _config_module(plan: dict[str, Any], path: tuple[str, ...]) -> dict[str, Any] | None:
    module = (plan.get("configuration") or {}).get("root_module")
    for name in path:
        module = (((module or {}).get("module_calls") or {}).get(name) or {}).get("module")
    return module


def _absolute(plan: dict[str, Any], path: tuple[str, ...], expr: Any, depth: int) -> list[str]:
    refs = [str(x) for x in expr.get("references", [])] if isinstance(expr, dict) else []
    out: list[str] = []
    for ref in refs:
        head, _, rest = ref.partition(".")
        name, _, attr = bare(rest).partition(".")
        followed: list[str] = []
        if head == "module" and not attr:
            if any(r.startswith(ref + ".") for r in refs):
                continue  # `module.net` beside `module.net.sg_id`
        elif head == "module" and depth < 10:
            child = _config_module(plan, (*path, name)) or {}
            value = ((child.get("outputs") or {}).get(attr) or {}).get("expression")
            followed = _absolute(plan, (*path, name), value, depth + 1)
        elif head == "var" and path and depth < 10:
            parent = _config_module(plan, path[:-1]) or {}
            call = (parent.get("module_calls") or {}).get(path[-1]) or {}
            value = (call.get("expressions") or {}).get(name)
            followed = _absolute(plan, path[:-1], value, depth + 1)
        out += followed or [join(path, ref)]
    return out


# Other resources that can own the same group, and the one that removes rules it doesn't list.
_GROUP_TYPES = (SG_TYPE, "aws_default_security_group", "awscc_ec2_security_group")
_EXCLUSIVE = "aws_vpc_security_group_rules_exclusive"
AWSCC_BUCKET_POLICY = "awscc_s3_bucket_policy"


def _also_owns(
    plan: dict[str, Any], changes: list[dict[str, Any]], address: str, sg_id: str | None
) -> list[str]:
    """Changed resources beside the contracted one that rewrite the same group's rules."""
    out: list[str] = []
    for rc in changes:
        where, change = str(rc.get("address")), rc.get("change", {})
        before, after = change.get("before") or {}, change.get("after") or {}
        if rc.get("type") in _GROUP_TYPES and where != address and sg_id:
            ids = {v.get(k) for v in (before, after) for k in ("id", "group_id")}
            if sg_id in ids:
                out.append(f"{where} manages the same security group ({sg_id}); check its rules")
        elif rc.get("type") == _EXCLUSIVE and after:
            target = after.get("security_group_id")
            refs = _config_refs(plan, where)
            if target and sg_id:
                other = target != sg_id
            else:
                same = any((bare(r) + ".").startswith(bare(address) + ".") for r in refs)
                other = not same and bool(refs) and all(_names_group(r) for r in refs)
            if not other:
                out.append(f"{where} removes every rule it doesn't list; check must_allow by hand")
    return out


def _names_group(ref: str) -> bool:
    return split(ref)[1].startswith(SG_TYPE + ".")


def _together(
    plan: dict[str, Any], c: BehaviorContract, sg_id: str | None, added: list[Rule]
) -> list[NetRule]:
    """The must_deny rules broken by `added` only in sum with the group's other rules: a wide
    range split over many resources looks narrow in each of them."""
    group = resource_change(plan, c.resource)
    live = {canonical(r) for r in (planned_rules(group, "after") if group else None) or []}
    rules = {canonical(r) for r in added}
    for rc in plan.get("resource_changes", []) if sg_id else []:
        if rc.get("type") not in RULE_TYPES:
            continue
        # The group's own `ingress` still lists the live rules this plan removes or edits.
        live -= {canonical(r) for r in rule_side(rc, "before")}
        if (rc.get("change", {}).get("after") or {}).get("security_group_id") == sg_id:
            rules |= {canonical(r) for r in rule_side(rc, "after")}
    rules |= live
    out = []
    for d in c.must_deny:
        # Not this change's doing if every rule it adds is internal or on another port.
        mine = [
            r
            for r in added
            if r.net.version == (6 if ":" in d.cidr else 4)
            and not is_internal(r.net)
            and not deny_holds([r], _anywhere(r, d))
        ]
        if mine and not deny_holds(sorted(rules), d):
            out.append(d)
    return out


def _anywhere(r: Rule, d: NetRule) -> NetRule:
    """`d` for exactly the range of `r`, to ask whether `r` is on the port it denies."""
    return d.model_copy(update={"cidr": str(r.net)})


def _removes_rule(rc: dict[str, Any]) -> str:
    return (
        f"{rc.get('address')} removes or narrows a separate rule on this group; "
        "check must_allow by hand"
    )


def _still_allowed(plan: dict[str, Any], c: BehaviorContract, sg_id: str | None) -> bool:
    """True when every must_allow source is still allowed after the plan's separate-rule changes,
    counted from the live rules the plan read on the unchanged group."""
    group = resource_change(plan, c.resource)
    live = planned_rules(group, "before") if group and not _changed(group) else None
    if live is None or sg_id is None:
        return False
    after = {canonical(r) for r in live}
    added: set[Rule] = set()
    for rc in plan.get("resource_changes", []):
        if rc.get("type") not in RULE_TYPES or not _changed(rc):
            continue
        change = rc.get("change", {})
        after -= {canonical(r) for r in rule_side(rc, "before")}
        if (change.get("after") or {}).get("security_group_id") == sg_id:
            added |= {canonical(r) for r in rule_side(rc, "after")}
    rules = sorted(after | added)
    return all(allow_holds(rules, r) for r in c.must_allow)


def _plan_sg_rules(
    plan: dict[str, Any],
    changes: list[dict[str, Any]],
    loaded: _Loaded,
    res: ContractResult | None,
    repo: Path,
    config: Config,
) -> ContractResult | None:
    """Judge separate ingress-rule resources that target the contracted group, so a rule added
    beside the group can't reopen what the contract denies (or remove what it must keep)."""
    c = loaded.contract
    assert isinstance(c, BehaviorContract)
    sg_id = group_id(plan, c.resource)
    violations: list[str] = []
    unknowns: list[str] = []
    keeps = res is None and _still_allowed(plan, c, sg_id)
    touched = False
    sure: list[Rule] = []  # what this plan adds to the group, one resource at a time
    unsure: list[Rule] = []  # and what it may add
    for rc in changes:
        if rc.get("type") not in RULE_TYPES:
            continue
        change = rc.get("change", {})
        after, unknown = change.get("after") or {}, change.get("after_unknown") or {}
        was = (change.get("before") or {}).get("security_group_id")
        target = after.get("security_group_id") or was
        lost = set(rule_side(rc, "before")) - set(rule_side(rc, "after"))
        refs = _config_refs(plan, str(rc.get("address")))
        named = any(r == c.resource or r.startswith(c.resource + ".") for r in refs)
        # The same group through count or for_each: maybe another instance, so not `named`.
        maybe = any((bare(r) + ".").startswith(bare(c.resource) + ".") for r in refs)
        if named or (target and sg_id and target == sg_id):
            hit = True
        elif target and sg_id and not unknown.get("security_group_id"):
            if was == sg_id and rule_side(rc, "before"):  # the rule moves to another group
                unknowns.append(_removes_rule(rc))
            continue  # a known id that isn't this group
        else:
            hit = False  # can't tell which group it targets
        added = rule_side(rc, "after")  # empty when the plan deletes the rule
        opens = [d for d in c.must_deny if not deny_holds(added, d)]
        proto_key = "protocol" if rc.get("type") == "aws_security_group_rule" else "ip_protocol"
        others = all(_names_group(r) for r in refs)
        elsewhere = bool(refs) and not hit and not maybe and others
        if set(added) - set(rule_side(rc, "before")):
            (sure if hit else [] if elsewhere else unsure).extend(added)
        if not elsewhere and after.get("type", "ingress") == "ingress":
            late = [k for k in RULE_VALUES if some(unknown.get(k))]
            if late:
                unknowns.append(
                    f"{rc.get('address')} adds a rule whose {late[0]} isn't known until apply"
                )
        uses_pl = after.get("prefix_list_id") or after.get("prefix_list_ids")
        by_list = uses_pl and after.get("type", "ingress") == "ingress" and not (hit and opens)
        if by_list and (pl_opens := _prefix_list_opens(c, after, proto_key)):
            unknowns.append(_prefix_list_reason(str(rc.get("address")), pl_opens[0]))
        if hit and opens:
            violations += [
                f"{rc.get('address')} breaks must_deny: {d.cidr} → {d.port}/{d.proto} is allowed"
                for d in opens
            ]
        elif opens:
            unknowns.append(
                f"{rc.get('address')} opens {opens[0].cidr} → {opens[0].port}/{opens[0].proto} "
                "on a group the plan doesn't name; check it isn't this one"
            )
        touched = touched or (hit and bool(added or rule_side(rc, "before")))
        if hit and not keeps and (lost or _deletes(rc) and rule_side(rc, "before")):
            unknowns.append(_removes_rule(rc))
    if res is None and touched:
        unknowns += _waiting(c, loaded.rel)
    if not violations and (broken := _together(plan, c, sg_id, sure)):
        violations += [
            f"the separate rules on this group together break must_deny: {d.cidr} → "
            f"{d.port}/{d.proto} is allowed"
            for d in broken
        ]
    elif unsure and (broken := _together(plan, c, sg_id, [*sure, *unsure])):
        d = broken[0]
        unknowns.append(
            f"separate rules on a group the plan doesn't name together open {d.cidr} → "
            f"{d.port}/{d.proto}; check it isn't this one"
        )
    unknowns += _also_owns(plan, changes, c.resource, sg_id)
    unknowns += [
        f"the plan changes {rc.get('address')}; if this group uses that prefix list, check its "
        "entries don't include the internet"
        for rc in changes
        if rc.get("type") in PREFIX_LIST_TYPES
    ]
    if not violations and not unknowns:
        return res
    if res is None:
        res = ContractResult(c.resource, loaded.rel, "PASS")
        _located(res, repo, config, c.resource)
    draft = "" if c.status == "approved" else " (draft contract)"
    res.violations += [Violation(v + draft) for v in violations]
    res.reasons = [*res.reasons, *(v + draft for v in violations), *unknowns]
    if res.violations:
        res.status = "BLOCK"
    elif res.status == "PASS":
        res.status = "UNKNOWN"
    return res


def _bucket_of(rc: dict[str, Any]) -> str:
    change = rc.get("change", {})
    return str((change.get("after") or change.get("before") or {}).get("bucket"))


def _policy_of(value: Any) -> dict[str, Any] | None:
    if not isinstance(value, str) or not value.strip():
        return None
    doc = json.loads(value)
    return doc if isinstance(doc, dict) else None


def _plan_iam(rc: dict[str, Any], loaded: _Loaded, repo: Path, config: Config) -> ContractResult:
    assert isinstance(loaded.contract, IamContract)
    address = str(rc.get("address"))
    result = ContractResult(address, loaded.rel, "PASS", subject="policy")
    _located(result, repo, config, address)
    change = rc.get("change", {})
    if _deletes(rc):
        return _finish(result, loaded, ["the plan deletes or replaces this policy"], [], [])
    if (change.get("after_unknown") or {}).get("policy"):
        return _finish(result, loaded, [], ["the planned policy is unknown until apply"], [])
    try:
        doc = _policy_of((change.get("after") or {}).get("policy"))
    except json.JSONDecodeError:
        return _finish(result, loaded, [], ["the planned policy isn't valid JSON"], [])
    try:
        before = _policy_of((change.get("before") or {}).get("policy"))
    except json.JSONDecodeError:
        before = None
    violations, unknowns, needles = iam_gate.judge(loaded.contract, doc or {}, before)
    return _finish(result, loaded, violations, unknowns, needles)


def _maybe_contracted_bucket(plan: dict[str, Any], rc: dict[str, Any]) -> bool:
    """The bucket this resource is for isn't known until apply, and it isn't simply a bucket the
    same plan creates."""
    change = rc.get("change", {})
    if not (change.get("after_unknown") or {}).get("bucket"):
        return False
    created = {
        str(x.get("address"))
        for x in plan.get("resource_changes", [])
        if x.get("type") == "aws_s3_bucket" and x.get("change", {}).get("actions") == ["create"]
    }
    created = {bare(a) for a in created}
    refs = _config_refs(plan, str(rc.get("address")), ("bucket",))
    return not refs or not all(
        any((bare(r) + ".").startswith(a + ".") for a in created) for r in refs
    )


def _plan_attached(
    plan: dict[str, Any],
    changes: list[dict[str, Any]],
    loaded: _Loaded,
    res: ContractResult | None,
) -> ContractResult | None:
    """Other policies the plan gives the contracted policy's principals (#105)."""
    assert isinstance(loaded.contract, IamContract)
    changed = {str(rc.get("address")) for rc in changes}
    mine, extras, notes = attach.from_plan(
        plan, changed, loaded.contract, partial(_config_refs, plan)
    )
    violations, unknowns = _judge_attached(loaded.contract, mine, extras)
    notes += attach.principal_changes(changes, mine)
    return _add(res, loaded, violations, [*notes, *unknowns])


def _judge_attached(
    c: IamContract, mine: set[str], extras: list[attach.Extra]
) -> tuple[list[str], list[str]]:
    violations: list[str] = []
    unknowns: list[str] = []
    for e in extras:
        hit = bool(mine & e.principals)
        if attach.reviewed(c, e) or not hit and e.sure and mine:
            continue
        who = "a principal of this policy" if hit else "a principal PosturaNet can't match to it"
        where = f"{e.address} gives {who} {e.label}"
        if e.doc is None:
            unknowns.append(
                f"{where}, which can't be read here; check it, then list it in reviewed_policies"
            )
            continue
        v, u = iam_gate.judge_extra(c, e.doc)
        (violations if hit else unknowns).extend(f"{where}: {x}" for x in v)
        unknowns += [f"{where}: {x}" for x in u]
    return violations, unknowns


def _add(
    res: ContractResult | None, loaded: _Loaded, violations: list[str], unknowns: list[str]
) -> ContractResult | None:
    """Add findings from beside the contracted resource to its own result."""
    if not violations and not unknowns:
        return res
    if res is None:
        res = ContractResult(loaded.contract.resource, loaded.rel, "PASS", subject="policy")
    res.violations += [Violation(v) for v in violations]
    res.reasons = [*res.reasons, *violations, *unknowns]
    res.status = "BLOCK" if res.violations else "UNKNOWN"
    return res


def _rebound(bucket: str, c: S3Contract) -> str:
    draft = "" if c.status == "approved" else " (draft contract)"
    return (
        f"breaks must_block: the public access block is for {bucket}, "
        f"not {', '.join(sorted(c.exposure))}{draft}"
    )


def _plan_s3(
    plan: dict[str, Any],
    changes: list[dict[str, Any]],
    loaded: _Loaded,
    repo: Path,
    config: Config,
) -> ContractResult | None:
    c = loaded.contract
    assert isinstance(c, S3Contract)
    buckets = set(c.exposure)
    block = next((rc for rc in changes if rc.get("address") == c.resource), None)
    policies = [
        rc
        for rc in changes
        if rc.get("type") == s3_gate.POLICY_TYPE
        and buckets
        & {
            str((rc.get("change", {}).get(side) or {}).get("bucket"))
            for side in ("before", "after")
        }
    ]
    # The bucket resource itself can carry a policy too.
    policies += [
        rc
        for rc in changes
        if rc.get("type") == "aws_s3_bucket"
        and _bucket_of(rc) in buckets
        and not _deletes(rc)
        and any(
            v.get("policy")
            for v in (rc["change"].get("before") or {}, rc["change"].get("after") or {})
        )
        and (rc["change"].get("before") or {}).get("policy")
        != (rc["change"].get("after") or {}).get("policy")
    ]
    cloud_control = [
        rc
        for rc in changes
        if rc.get("type") == "awscc_s3_bucket"
        and buckets
        & {(rc["change"].get(side) or {}).get("bucket_name") for side in ("before", "after")}
    ]
    # Another resource that writes the same setting wins or loses by apply order.
    rivals = [
        rc
        for rc in changes
        if rc.get("type") in s3_gate.BLOCK_TYPES
        and rc is not block
        and f"{rc.get('type')}." in c.resource
        and s3_gate.judge_flags(c, (rc.get("change", {}).get("after") or {}))[0]
        and (
            rc.get("type") == s3_gate.BLOCK_TYPES[1]
            or _bucket_of(rc) in buckets
            or _maybe_contracted_bucket(plan, rc)
        )
    ]
    unsure = [
        rc
        for rc in changes
        if rc.get("type") == s3_gate.POLICY_TYPE
        and rc not in policies
        and _maybe_contracted_bucket(plan, rc)
    ]
    if not (block or policies or rivals or unsure or cloud_control):
        return None
    result = ContractResult(c.resource, loaded.rel, "PASS", subject="public access block")
    violations: list[str] = []
    unknowns: list[str] = [
        f"{rc.get('address')} is for a bucket that isn't known until apply; check it isn't this one"
        for rc in unsure
    ] + [
        f"{rc.get('address')} also sets these public access settings and leaves some off; "
        "which one wins depends on apply order"
        for rc in rivals
    ]
    unknowns += [
        f"PosturaNet doesn't read awscc_s3_bucket; check that {rc.get('address')} keeps public "
        "access blocked"
        for rc in cloud_control
    ]
    needles: list[str] = []
    if block is not None:
        _located(result, repo, config, c.resource)
        if _deletes(block) and "create" not in block["change"]["actions"]:
            violations.append("the plan deletes the public access block (must_block)")
            needles.append("must_block")
        else:
            change = block.get("change", {})
            after, unknown = change.get("after") or {}, change.get("after_unknown") or {}
            flags = {f: "<unknown>" if unknown.get(f) else after.get(f) for f in FLAG_NAMES}
            v, u = s3_gate.judge_flags(c, flags)
            violations += v
            unknowns += u
            needles += ["must_block"] * len(v)
            if block.get("type") == s3_gate.BLOCK_TYPES[0]:
                was = (change.get("before") or {}).get("bucket")
                if after.get("bucket") and after["bucket"] not in buckets:
                    violations.append(_rebound(str(after["bucket"]), c))
                    needles.append("must_block")
                elif unknown.get("bucket") and was:
                    unknowns.append("the public access block may move to another bucket")
    for rc in policies:
        change = rc.get("change", {})
        bucket = _bucket_of(rc)
        if result.source_file is None:
            result.subject = "bucket policy"
            _located(result, repo, config, str(rc.get("address")))
        if (change.get("after_unknown") or {}).get("policy"):
            unknowns.append(f"the {bucket} policy is unknown until apply")
            continue
        try:
            before = _policy_of((change.get("before") or {}).get("policy"))
            after_doc = (
                None
                if _deletes(rc) and "create" not in change.get("actions", [])
                else (_policy_of((change.get("after") or {}).get("policy")))
            )
        except json.JSONDecodeError:
            unknowns.append(f"the {bucket} policy isn't valid JSON")
            continue
        v, u, n = s3_gate.judge_policy(c, bucket, after_doc, before or {})
        violations += v
        unknowns += u
        needles += n
    return _finish(result, loaded, violations, unknowns, needles)


# --- source (offline)


def check_source(repo: Path, config: Config, files: list[Path] | None = None) -> GateResult:
    """Judge every contract from the HCL. With `files`, only contracts on resources in them."""
    wanted = None if files is None else {f.resolve() for f in files}
    results: list[ContractResult] = []
    contracts = _all_contracts(repo, config)
    if any(cfn.split_address(x.contract.resource) for x in contracts):
        results += _unreadable_templates(repo, files or [])
    with ExitStack() as stack:
        assembly: list[tuple[Path, str] | str] = []  # synthesized once, on first use
        export: list[pulumi.stack.Export | str] = []  # read once, on first use
        trees: list[Tree] = []  # the Terraform modules, read once, on first use

        def one(loaded: _Loaded) -> ContractResult | None:
            c = loaded.contract
            if pulumi.split_address(c.resource):
                if not export:
                    try:
                        export.append(pulumi.load_export(repo, config, None))
                    except StageStop as exc:
                        export.append(exc.reason)
                return _source_pulumi(loaded, repo, config, wanted, export[0])
            if cdk.split_address(c.resource):
                if not assembly:
                    try:
                        found = stack.enter_context(cdk.assembly(repo, config, None, dry=False))
                        assembly.append(found)
                    except StageStop as exc:
                        assembly.append(exc.reason)
                return _source_cdk(loaded, repo, config, wanted, assembly[0])
            if cfn.split_address(c.resource):
                return _source_cfn(loaded, repo, config, wanted)
            if not trees:
                trees.append(read_tree(repo / config.terraform.root, repo))
            tree = trees[0]
            move = tree.moved(c.resource)
            there = loaded if move is None else _at(loaded, move[0])
            if isinstance(c, BehaviorContract):
                res = _source_sg(there, repo, config, wanted, tree)
            elif isinstance(c, IamContract):
                res = _source_iam(there, repo, config, wanted, tree)
            else:
                res = _source_s3(there, repo, config, wanted, tree)
            if off := tree.turned_off(there.contract.resource):
                why, file = off
                if res is None and (wanted is None or file.resolve() in wanted):
                    res = ContractResult(there.contract.resource, loaded.rel, "PASS")
                if res is not None:
                    res.reasons.append(f"{why} ({_rel(repo, file)}), so Terraform would delete it")
                    res.status = "BLOCK" if res.violations else "UNKNOWN"
            if move is None:
                return res
            if res is None and wanted is not None and move[1].resolve() not in wanted:
                return None
            res = res or ContractResult(move[0], loaded.rel, "PASS")
            return _moved(res, c.resource, move[0])

        for loaded in contracts:
            if (res := _guarded(loaded, partial(one, loaded))) is not None:
                results.append(res)
    results += _source_changes(repo, config, wanted, contracts, results)
    return GateResult(_overall(results), results, "source")


def _source_changes(
    repo: Path,
    config: Config,
    wanted: set[Path] | None,
    contracts: list[_Loaded],
    already: list[ContractResult],
) -> list[ContractResult]:
    """FR-55 and FR-61 on what the working tree changes since the last commit."""
    try:
        every = source_diff.changes(repo)
    except StageStop as stop:
        return [ContractResult("source", destructive.CONFIG_FILE, "UNKNOWN", [stop.reason])]
    found = [c for c in every if wanted is None or c.file in wanted or c.causes & wanted]

    # The source has no module path, so an approval of `module.a.x.y[0]` counts for `x.y`.
    def local(allow: list[str]) -> list[str]:
        return sorted({*allow, *(split(a)[1] for a in allow)})

    c = config.contracts
    here = c.model_copy(
        update={"allow_destroy": local(c.allow_destroy), "allow_exposure": local(c.allow_exposure)}
    )
    covered = {x.contract.resource: x.contract for x in contracts}
    accounts = _contract_accounts(contracts) | _allowed_accounts(repo / config.terraform.root)
    config = config.model_copy(update={"contracts": here})
    results = _lost_grants(repo, contracts, found, every)
    labeled: list[tuple[ContractResult, str]] = []
    # each environment and module call on its own; what they share is said once
    for label in dict.fromkeys(c.seen_with for c in found):
        part = [c for c in found if c.seen_with == label]
        where = {str(c.change["address"]): c for c in part}
        rcs = [c.change for c in part]
        judged = _judge_change(rcs, config, covered, already, "source", accounts)
        stopped = {r.address for r in judged}
        for address, change in where.items():
            allowed = destructive.approved(address, here.allow_destroy) or not c.destructive
            if change.doubt and not allowed and address not in stopped:
                judged.append(
                    ContractResult(
                        address,
                        destructive.CONFIG_FILE,
                        "UNKNOWN",
                        [change.doubt],
                        subject="change",
                        rule="destructive",
                    )
                )
        said = {(r.address, r.status, tuple(r.reasons)) for r in results}
        for res in judged:
            if (at := where.get(res.address)) is not None and at.line is not None:
                res.source_file = at.file.relative_to(repo.resolve()).as_posix()
                res.source_line = at.line
            if (res.address, res.status, tuple(res.reasons)) not in said:
                results.append(res)
                labeled.append((res, label))
    for res, label in labeled:
        if label:
            res.reasons = [*res.reasons, f"seen {label}"]
    return results


def _contract_accounts(contracts: list[_Loaded]) -> set[str]:
    """The account in the ARN of each policy a contract covers."""
    found = (getattr(x.contract, "policy_arn", None) for x in contracts)
    return {a for arn in found for a in re.findall(r"::(\d{12}):", str(arn))}


def _allowed_accounts(root: Path) -> set[str]:
    """The accounts the AWS provider block says this code may run in."""
    text = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in root.glob("*.tf"))
    lists = re.findall(r"(?m)^\s*allowed_account_ids\s*=\s*\[([^\]]*)\]", text)
    return set(re.findall(r'"(\d{12})"', " ".join(lists)))


def _lost_grants(
    repo: Path,
    contracts: list[_Loaded],
    found: list[source_diff.SourceChange],
    every: list[source_diff.SourceChange],
) -> list[ContractResult]:
    """A bucket policy the working tree deletes or narrows, compared with the last commit: the
    policy as it is now can't show which account used to have access."""

    def doc(c: source_diff.SourceChange, side: str) -> dict[str, Any] | None:
        policy = (c.change["change"].get(side) or {}).get("policy")
        return policy if isinstance(policy, dict) else None

    policies = [c for c in every if c.change["type"] == s3_gate.POLICY_TYPE]
    out = []
    for changed in policies:
        before, after = doc(changed, "before"), doc(changed, "after")
        gone = changed.change["change"]["actions"] == ["delete"]
        if changed not in found or before is None or after is None and not gone:
            continue  # a policy that can't be read is UNKNOWN already
        if gone:  # it may only have moved to another name or file
            new = [c for c in policies if c.change["change"]["actions"] == ["create"]]
            named = s3_gate.buckets(before)
            after = next(
                (d for c in new if (d := doc(c, "after")) and s3_gate.buckets(d) == named), None
            )
        for loaded in contracts:
            c = loaded.contract
            names = s3_gate.buckets(before)
            if not isinstance(c, S3Contract) or names and not names & set(c.exposure):
                continue
            bucket = min(names & set(c.exposure), default="bucket")
            v, u, needles = s3_gate.lost_grants(c, bucket, after, before)
            if not names:  # the policy names its bucket by reference
                u, v, needles = (
                    [f"{x}, if this is the contracted bucket's policy" for x in v + u],
                    [],
                    [],
                )
            if not v and not u:
                continue
            result = ContractResult(c.resource, loaded.rel, "PASS", subject="bucket policy")
            result.source_file = changed.file.relative_to(repo.resolve()).as_posix()
            result.source_line = changed.line
            out.append(_finish(result, loaded, v, u, needles))
    return out


def _unreadable_templates(repo: Path, files: list[Path]) -> list[ContractResult]:
    """An edited file that looks like a template but no longer parses can't be checked: UNKNOWN,
    never a silent PASS (find_templates would just skip it)."""
    out = []
    for f in files:
        text = cfn_template.maybe_template(f)
        if text is None:
            continue
        try:
            cfn_template.parse(text, f)
        except cfn_template.TemplateError as exc:
            try:
                rel = f.resolve().relative_to(repo.resolve()).as_posix()
            except ValueError:
                rel = f.as_posix()
            reason = f"{exc}; can't check the contracts in it"
            out.append(
                ContractResult(rel, "", "UNKNOWN", [reason], source_file=rel, subject="template")
            )
    return out


def _in_scope(repo: Path, file_rel: str, wanted: set[Path] | None) -> bool:
    return wanted is None or (repo / file_rel).resolve() in wanted


def _source_sg(
    loaded: _Loaded, repo: Path, config: Config, wanted: set[Path] | None, tree: Tree
) -> ContractResult | None:
    c = loaded.contract
    assert isinstance(c, BehaviorContract)
    result = ContractResult(c.resource, loaded.rel, "PASS")
    block = _source_block(repo, config, c.resource)
    if isinstance(block, str):
        return _missing(result, repo, config, wanted, block)
    file_rel, line = block
    result.source_file, result.source_line = file_rel, line
    rtype, name = _type_and_name(c.resource)
    directory = (repo / file_rel).parent
    # Separate rule resources count too, in any file (#102) or module (#103), so a rule added
    # elsewhere can't reopen what the contract denies. An edit to such a file, or to a module
    # call that leads to it, brings the contract into scope.
    separate = source_rules(repo, tree, c.resource)
    found = [r for r in separate if r.relevant(c)]
    # Rules that each look narrow, on a group the code doesn't name.
    loose = [r for r in separate if r.target == "unknown" and r.rules and r not in found]
    exclusive = _source_exclusive(repo, tree, c.resource)
    shadows = _shadows(repo, directory)
    near = [f for r in (*found, *loose) for f in r.files]
    near += [f for _, files in exclusive for f in files]
    if not any(_in_scope(repo, rel, wanted) for rel in [file_rel, *near, *shadows]):
        return None
    try:
        sg = parse_security_group(repo / file_rel, line, rtype, name)
    except StageStop as exc:
        result.status, result.reasons = "UNKNOWN", [exc.reason]
        return result
    extra = [rule for r in found if r.target == "this" and r.rules for rule in r.rules]
    rules = {*sg.rules(), *extra}
    result = _judge(result, c, sorted(rules), loaded.text)
    result.reasons += [*shadows.values(), *(why for why, _ in exclusive)]
    if not result.violations:
        rules |= {rule for r in loose for rule in r.rules or []}
        if broken := [d for d in c.must_deny if not deny_holds(sorted(rules), d)]:
            d = broken[0]
            result.reasons.append(
                f"{len(loose)} separate rules on a group the code doesn't name together open "
                f"{d.cidr} → {d.port}/{d.proto}; check it isn't this one"
            )
    for b in sg.blocks:
        if "prefix_list_ids" in b.extras:
            entry = {"from_port": b.from_port, "to_port": b.to_port, "protocol": b.protocol}
            if opens := _prefix_list_opens(c, entry, "protocol"):
                result.reasons.append(_prefix_list_reason(f"{file_rel}:{line}", opens[0]))
    for r in found:
        where = f"{r.address} ({r.file_rel}:{r.line})"
        if r.rules is None:
            what = "adds rules to this group" if r.target == "this" else "may add rules here"
            result.reasons.append(f"{where} {what} that aren't literal values; can't check them")
            continue
        for d in r.opens(c):
            if r.target == "this":
                result.reasons.append(f"{where} opens {d.cidr} → {d.port}/{d.proto}")
            else:
                result.reasons.append(
                    f"{where} opens {d.cidr} → {d.port}/{d.proto} on a group the code doesn't "
                    "name; check it isn't this one"
                )
    if result.status == "PASS" and len(result.reasons) > len(result.violations):
        result.status = "UNKNOWN"
    return result


def _source_exclusive(repo: Path, tree: Tree, group: str) -> list[tuple[str, list[str]]]:
    """(reason, files) for resources that remove every rule of the group they don't list."""
    out: list[tuple[str, list[str]]] = []
    for inst in tree.instances:
        for h in inst.headers("resource", _EXCLUSIVE, r"[\w-]+"):
            t = tree.resolve(inst, attr_expr(h, "security_group_id"))
            if t is not None and _names_group(t.resource) and (t.path, t.resource) != split(group):
                continue
            where = join(inst.path, f"{_EXCLUSIVE}.{h.labels[1]}")
            files = [_rel(repo, f) for f in (h.file, *(call.file for call in inst.calls))]
            out.append(
                (f"{where} removes every rule it doesn't list; check must_allow by hand", files)
            )
    return out


# Terraform reads these too, but PosturaNet's HCL reader doesn't: JSON syntax, OpenTofu's own
# extensions, and override files that merge into (and can replace) a resource's blocks.
_OTHER_SYNTAX = (".tf.json", ".tofu", ".tofu.json")


def _shadows(repo: Path, directory: Path) -> dict[str, str]:
    """Repo-relative file -> reason, for files in `directory` that can change its resources
    without PosturaNet reading them. Any of them makes the source check UNKNOWN."""
    out: dict[str, str] = {}
    for p in sorted(directory.iterdir()) if directory.is_dir() else []:
        name = p.name
        override = name == "override.tf" or name.endswith("_override.tf")
        if not p.is_file() or not (override or name.endswith(_OTHER_SYNTAX)):
            continue
        rel = _rel(repo, p)
        what = "an override file" if override else "Terraform in a syntax PosturaNet doesn't read"
        out[rel] = f"{rel} is {what}; it can change this resource, so check the plan"
    return out


def _rel(repo: Path, p: Path) -> str:
    try:
        return p.resolve().relative_to(repo.resolve()).as_posix()
    except ValueError:
        return p.as_posix()


def _missing(
    result: ContractResult, repo: Path, config: Config, wanted: set[Path] | None, why: str
) -> ContractResult | None:
    """The contracted resource isn't in the source. Whole-repo check: UNKNOWN. File check:
    UNKNOWN when an edited file sits where the resource should be, since the edit may have
    deleted or moved it; never a silent PASS."""
    if wanted is not None:
        directory = _module_dir(repo, config, result.address)
        if isinstance(directory, str) or not any(f.parent == directory for f in wanted):
            return None
    result.status, result.reasons = "UNKNOWN", [why]
    return result


def _source_iam(
    loaded: _Loaded, repo: Path, config: Config, wanted: set[Path] | None, tree: Tree
) -> ContractResult | None:
    """The contracted policy, and other policies the code gives its principals (#105)."""
    c = loaded.contract
    assert isinstance(c, IamContract)
    res = _source_policy(loaded, repo, config, wanted)
    mine, extras = attach.from_source(tree, c)
    near = [e for e in extras if wanted is None or any(f.resolve() in wanted for f in e.files)]
    violations, unknowns = _judge_attached(c, mine, near)
    return _add(res, loaded, violations, unknowns)


def _source_policy(
    loaded: _Loaded, repo: Path, config: Config, wanted: set[Path] | None
) -> ContractResult | None:
    c = loaded.contract
    assert isinstance(c, IamContract)
    result = ContractResult(c.resource, loaded.rel, "PASS", subject="policy")
    block = _source_block(repo, config, c.resource)
    if isinstance(block, str):
        return _missing(result, repo, config, wanted, block)
    file_rel, line = block
    result.source_file, result.source_line = file_rel, line
    path = repo / file_rel
    shadows = _shadows(repo, path.parent)
    if not any(_in_scope(repo, rel, wanted) for rel in [file_rel, *shadows]):
        return None
    try:
        doc = policy_json(path.parent, path, line)
    except Unsupported as exc:
        return _finish(result, loaded, [], [str(exc)], [])
    violations, unknowns, needles = iam_gate.judge(c, doc)
    return _finish(result, loaded, violations, [*unknowns, *shadows.values()], needles)


def _source_s3(
    loaded: _Loaded, repo: Path, config: Config, wanted: set[Path] | None, tree: Tree
) -> ContractResult | None:
    c = loaded.contract
    assert isinstance(c, S3Contract)
    result = ContractResult(c.resource, loaded.rel, "PASS", subject="public access block")
    violations: list[str] = []
    unknowns: list[str] = []
    needles: list[str] = []
    touched = False
    block = _source_block(repo, config, c.resource)
    if isinstance(block, str):
        unknowns.append(block)
        home = _module_dir(repo, config, c.resource)  # an edit there may have deleted it
        touched = wanted is None or isinstance(home, Path) and any(f.parent == home for f in wanted)
    else:
        file_rel, line = block
        result.source_file, result.source_line = file_rel, line
        touched = _in_scope(repo, file_rel, wanted)
        text = (repo / file_rel).read_text(encoding="utf-8")
        flags, unread = _source_flags(text, line)
        unknowns += unread
        v, u = s3_gate.judge_flags(c, flags)
        violations += v
        unknowns += u
        needles += ["must_block"] * len(v)
        shadows = _shadows(repo, (repo / file_rel).parent)
        touched = touched or any(_in_scope(repo, rel, wanted) for rel in shadows)
        unknowns += shadows.values()
    path, local = split(c.resource)
    home_target: Target | None = None
    for inst in tree.instances:
        for h in inst.headers("resource", s3_gate.BLOCK_TYPES[0], r"[\w-]+"):
            if (inst.path, ".".join(h.labels)) == (path, local):
                name, home_target = tree.bucket(inst, attr_expr(h, "bucket"))
                if name is not None and name not in c.exposure:
                    violations.append(_rebound(name, c))
                    needles.append("must_block")
    for inst, h in _bucket_resources(tree):
        rtype = h.labels[0]
        if (inst.path, ".".join(h.labels)) == (path, local):
            continue
        name, target = tree.bucket(inst, attr_expr(h, "bucket"))
        if name is not None:
            if name not in c.exposure:
                continue
        elif target is not None and home_target is not None and target != home_target:
            continue
        same = target is not None and target == home_target
        bucket = name or (next(iter(c.exposure), None) if same else None)
        prel = _rel(repo, h.file)
        files = [prel, *(_rel(repo, call.file) for call in inst.calls)]
        if not any(_in_scope(repo, f, wanted) for f in files):
            continue
        where = f"{prel}:{h.line}"
        if rtype == s3_gate.BLOCK_TYPES[0]:
            flags = _source_flags(h.text, h.line)[0]
            if s3_gate.judge_flags(c, flags)[0]:
                touched = True
                which = "also sets" if bucket else "may also set"
                unknowns.append(
                    f"{join(inst.path, '.'.join(h.labels))} ({where}) {which} this bucket's public "
                    "access settings and leaves some off"
                )
            continue
        if rtype == "aws_s3_bucket" and "policy" not in block_text(h):
            continue
        touched = True
        if result.source_file is None or result.status == "PASS" and not violations:
            result.source_file, result.source_line, result.subject = prel, h.line, "bucket policy"
        if bucket is None:
            unknowns.append(f"can't tell which bucket the policy in {where} is for")
            continue
        if rtype != s3_gate.POLICY_TYPE:
            unknowns.append(f"PosturaNet doesn't read the {bucket} policy in {rtype} ({where})")
            continue
        try:
            doc = policy_json(h.file.parent, h.file, h.line)
        except Unsupported as exc:
            unknowns.append(f"{bucket} policy: {exc}")
            continue
        v, u, n = s3_gate.judge_policy(c, bucket, doc, None)
        violations += v
        unknowns += u
        needles += n
    if not touched:
        return None
    return _finish(result, loaded, violations, unknowns, needles)


def _source_flags(text: str, line: int) -> tuple[dict[str, Any], list[str]]:
    """The Block Public Access settings of the block at `line`, and why some can't be read."""
    flags: dict[str, Any] = {}
    unread: list[str] = []
    for f in FLAG_NAMES:
        try:
            value = lookup(text, line, f)
        except Unsupported as exc:
            unread.append(str(exc))
            value = True
        flags[f] = None if value is ABSENT or value is BLOCK else value
    return flags, unread


def _bucket_resources(tree: Tree) -> Iterator[tuple[Instance, Header]]:
    """Every resource in the code that can set a bucket's policy or public access block."""
    types = (
        s3_gate.POLICY_TYPE,
        s3_gate.BLOCK_TYPES[0],
        AWSCC_BUCKET_POLICY,
        "aws_s3_bucket",
    )
    for inst in tree.instances:
        for rtype in types:
            for h in inst.headers("resource", rtype, r"[\w-]+"):
                yield inst, h


def _intrinsic_anywhere(v: Any) -> bool:
    if cfn_template.is_intrinsic(v):
        return True
    if isinstance(v, dict):
        return any(_intrinsic_anywhere(x) for x in v.values())
    return isinstance(v, list) and any(_intrinsic_anywhere(x) for x in v)


def _source_cfn(
    loaded: _Loaded, repo: Path, config: Config, wanted: set[Path] | None
) -> ContractResult | None:
    """A contract on a CloudFormation resource, judged from the template (literals only)."""
    c = loaded.contract
    result = ContractResult(c.resource, loaded.rel, "PASS", subject=_subject(c))
    parts = cfn.split_address(c.resource)
    assert parts is not None
    stack, logical = parts
    logical, _, name = logical.partition(".")  # `.<PolicyName>` marks an inline IAM policy
    res = cfn.resolve(repo, config, stack, logical)
    if isinstance(res, str):  # an edit to a template may have deleted or renamed it
        edited = wanted is None or any(cfn_template.maybe_template(f) is not None for f in wanted)
        return _finish(result, loaded, [], [res], []) if edited else None
    file_rel = res.template.path.resolve().relative_to(repo.resolve()).as_posix()
    result.source_file, result.source_line = file_rel, res.line
    if not _in_scope(repo, file_rel, wanted):
        return None
    return _judge_template(result, loaded, res, name)


def _subject(c: AnyContract) -> str:
    if isinstance(c, BehaviorContract):
        return "ingress"
    return "policy" if isinstance(c, IamContract) else "public access block"


_CDK_SOURCES = (".ts", ".js", ".mjs", ".cjs", ".py", ".java", ".cs", ".go")


def _source_cdk(
    loaded: _Loaded,
    repo: Path,
    config: Config,
    wanted: set[Path] | None,
    assembly: tuple[Path, str] | str,
) -> ContractResult | None:
    """A contract on a CDK construct, judged from the synthesized template; the result points
    at the construct in the program source."""
    c = loaded.contract
    result = ContractResult(c.resource, loaded.rel, "PASS", subject=_subject(c))
    parts = cdk.split_address(c.resource)
    assert parts is not None
    try:
        target = (
            assembly if isinstance(assembly, str) else cdk.resolve(repo, config, *assembly, *parts)
        )
    except StageStop as exc:
        target = exc.reason
    if isinstance(target, str):  # an edit to the program may have deleted or renamed it
        edited = wanted is None or any(f.suffix in _CDK_SOURCES for f in wanted)
        return _finish(result, loaded, [], [target], []) if edited else None
    file_rel = target.construct.file.resolve().relative_to(repo.resolve()).as_posix()
    result.source_file, result.source_line = file_rel, target.construct.line
    if not _in_scope(repo, file_rel, wanted):
        return None
    return _judge_template(result, loaded, target.res)


def _source_pulumi(
    loaded: _Loaded,
    repo: Path,
    config: Config,
    wanted: set[Path] | None,
    export: pulumi.stack.Export | str,
) -> ContractResult | None:
    """A contract on a Pulumi resource, judged from the literals in the program (as the
    working tree has them); the stack export only maps the address to the code."""
    c = loaded.contract
    result = ContractResult(c.resource, loaded.rel, "PASS", subject=_subject(c))
    try:
        target = (
            export
            if isinstance(export, str)
            else pulumi.resolve_address(repo, config, c.resource, export)
        )
    except StageStop as exc:
        target = exc.reason
    if isinstance(target, str):
        # an edit to any program file may be what broke the mapping: UNKNOWN, never a silent PASS
        return (
            _finish(result, loaded, [], [target], [])
            if _touches_program(repo, config, wanted)
            else None
        )
    file_rel = target.construct.file.resolve().relative_to(repo.resolve()).as_posix()
    result.source_file, result.source_line = file_rel, target.construct.line
    if wanted is not None and not {p.construct.file.resolve() for p in target.parts()} & wanted:
        return None
    judged = _judge_template(result, loaded, target.res)
    if isinstance(c, S3Contract) and pulumi.stack.bucket_policies(target):
        judged.reasons.append(
            "the program has aws.s3.BucketPolicy resources; PosturaNet doesn't judge their "
            "statements on Pulumi programs yet"
        )
        judged.status = "BLOCK" if judged.status == "BLOCK" else "UNKNOWN"
    return judged


def _touches_program(repo: Path, config: Config, wanted: set[Path] | None) -> bool:
    if wanted is None:
        return True
    try:
        files = pulumi.stack.program(repo, config).files()
    except StageStop:
        return True
    return any(f.resolve() in wanted for f in files)


def _judge_template(
    result: ContractResult, loaded: _Loaded, res: cfn.CfnResource, name: str = ""
) -> ContractResult:
    c = loaded.contract
    if res.template.rewritten:
        why = "a macro or Fn::Transform can change this template at deploy time"
        return _finish(result, loaded, [], [why], [])
    condition = cfn_template.value(cfn_template.get(res.node, "Condition"))
    # Constant conditions only: a parameter's value depends on the deployed stack.
    constant = Scope(res.template, res.stack, _params={})
    if isinstance(condition, str) and constant.condition(condition) is False:
        why = f"{res.logical_id} has Condition {condition}, which is false: it would be deleted"
        return _finish(result, loaded, [], [why], [])
    try:
        if isinstance(c, BehaviorContract):
            sg = cfn.parse_sg(res)
            result = _judge(result, c, sg.rules(), loaded.text)
            for prop, _, lo, hi, proto in (p for e in sg.entries for p in e.peers):
                entry = {"from_port": lo, "to_port": hi, "protocol": proto}
                if prop != "SourcePrefixListId":
                    continue
                if opens := _prefix_list_opens(c, entry, "protocol"):
                    result.reasons.append(_prefix_list_reason(c.resource, opens[0]))
                    result.status = "BLOCK" if result.violations else "UNKNOWN"
            return result
        if isinstance(c, IamContract):
            # stops on anything that isn't a literal statement list
            doc = cfn_template.value(cfn.parse_policy(res, name or None).doc)
            if _intrinsic_anywhere(doc):
                return _finish(result, loaded, [], ["the policy uses intrinsic functions"], [])
            violations, unknowns, needles = iam_gate.judge(c, doc)
            everything = {k: cfn_template.value(n) for k, n in res.template.resources.items()}
            prefix = res.address.removesuffix(res.logical_id)
            mine, extras = attach.from_template(everything, c, prefix, res.logical_id, name)
            more, unsure = _judge_attached(c, mine, extras)
            return _finish(result, loaded, violations + more, unknowns + unsure, needles)
    except StageStop as exc:
        return _finish(result, loaded, [], [exc.reason], [])
    assert isinstance(c, S3Contract)
    violations, unknowns = s3_gate.judge_flags(c, cfn.s3_flags(res))
    needles = ["must_block"] * len(violations)
    for lid, node in res.template.resources.items():
        if cfn_template.value(cfn_template.get(node, "Type")) != "AWS::S3::BucketPolicy":
            continue
        props = cfn_template.value(cfn_template.get(node, "Properties")) or {}
        target = props.get("Bucket")
        bucket = (
            target
            if isinstance(target, str)
            else next(iter(c.exposure), None)
            if target == {"Ref": res.logical_id}
            else None
        )
        if bucket is None:
            unknowns.append(f"can't tell which bucket {lid} is for")
            continue
        if bucket not in c.exposure:
            continue
        doc = props.get("PolicyDocument")
        if _intrinsic_anywhere(doc) or not isinstance(doc, dict):
            unknowns.append(f"{lid} uses intrinsic functions")
            continue
        v, u, n = s3_gate.judge_policy(c, bucket, doc, None)
        violations += v
        unknowns += u
        needles += n
    return _finish(result, loaded, violations, unknowns, needles)


_SEGMENT = re.compile(r"module\.([A-Za-z0-9_-]+)(?:\[[^\]]*\])?\.")


def _type_and_name(address: str) -> tuple[str, str]:
    tail = _SEGMENT.sub("", address)
    rtype, _, name = tail.partition(".")
    return rtype, re.sub(r"\[.*\]$", "", name)


_KNOWN = (SG_TYPE, IAM_TYPE, s3_gate.POLICY_TYPE, *s3_gate.BLOCK_TYPES)


def _module_dir(repo: Path, config: Config, address: str) -> Path | str:
    """The directory of the module that holds `address`, or why it can't be found."""
    directory = (repo / config.terraform.root).resolve()
    for module in _SEGMENT.findall(address):
        found = find_module_source(directory, module)
        if found is None:
            return f'module "{module}" block not found'
        source, _ = found
        if not is_local_source(source):
            return f'module "{module}" uses a remote source ({source})'
        directory = (directory / source).resolve()
    return directory


def _source_block(repo: Path, config: Config, address: str) -> tuple[str, int] | str:
    """(file, line) of the resource block for `address`, or why it can't be found."""
    directory = _module_dir(repo, config, address)
    if isinstance(directory, str):
        return directory
    rtype, name = _type_and_name(address)
    if rtype not in _KNOWN:
        return f"PosturaNet doesn't check {rtype} changes"
    block = find_resource_block(directory, rtype, name)
    if block is None:
        return f'resource "{rtype}" "{name}" not found in this checkout'
    if count_resource_blocks(directory, rtype, name) > 1:
        return f'resource "{rtype}" "{name}" appears more than once (one may be in a comment)'
    try:
        file_rel = block.file.resolve().relative_to(repo.resolve()).as_posix()
    except ValueError:
        return f"{address} is defined outside the repo"
    return file_rel, block.line
