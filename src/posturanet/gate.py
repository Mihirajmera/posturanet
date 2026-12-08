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
from contextlib import ExitStack
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ValidationError
from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from posturanet import cdk, cfn, destructive, pulumi
from posturanet.cfn import template as cfn_template
from posturanet.configfix.hcl_attrs import ABSENT, BLOCK, Unsupported, lookup, resource_block
from posturanet.errors import StageStop
from posturanet.iamfix import gate as iam_gate
from posturanet.iamfix.doc import policy_json
from posturanet.locate.hcl_index import (
    block_span,
    find_module_source,
    find_resource_block,
    is_local_source,
)
from posturanet.models import BehaviorContract, Config, NetRule
from posturanet.models.iam import IamContract
from posturanet.models.s3 import S3Contract
from posturanet.s3fix import FLAG_NAMES
from posturanet.s3fix import gate as s3_gate
from posturanet.synth.sg_rules import Rule, parse_security_group, rules_from_state
from posturanet.validate.invariants import allow_holds, deny_holds
from posturanet.validate.plan_scope import planned_rules

GateStatus = Literal["PASS", "BLOCK", "UNKNOWN"]
SG_TYPE = "aws_security_group"
# Standalone rules that add ingress to a group without touching the group resource itself.
RULE_TYPES = ("aws_vpc_security_group_ingress_rule", "aws_security_group_rule")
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
    rule: Literal["contract", "destructive"] = "contract"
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
    kinds = [("contract", "contract", "break"), ("destructive", "resource", "destroy")]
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
    text = path.read_text(encoding="utf-8")
    models: dict[str, type[BaseModel]] = {"s3_public": S3Contract, "iam": IamContract}
    try:
        data = YAML(typ="safe").load(text)
        kind = data.get("kind", "network") if isinstance(data, dict) else "network"
        contract = models.get(kind, BehaviorContract).model_validate(data)
    except (YAMLError, ValidationError) as exc:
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
    return [c for p in sorted(directory.glob("*.yaml")) if (c := _load(p, repo)) is not None]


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
    result.reasons = [v.message for v in result.violations]
    result.status = "BLOCK" if result.violations else "PASS"
    return result


def _changed(rc: dict[str, Any]) -> bool:
    actions = rc.get("change", {}).get("actions", [])
    return rc.get("mode", "managed") == "managed" and actions not in (["no-op"], ["read"])


def _deletes(rc: dict[str, Any]) -> bool:
    return "delete" in rc.get("change", {}).get("actions", [])


def check_plan(plan: dict[str, Any], repo: Path, config: Config) -> GateResult:
    contracts = _all_contracts(repo, config)
    changes = [rc for rc in plan.get("resource_changes", []) if _changed(rc)]
    by_address = {str(rc.get("address")): rc for rc in changes}
    results: list[ContractResult] = []
    for loaded in contracts:
        c = loaded.contract
        if isinstance(c, BehaviorContract):
            rc = by_address.get(c.resource)
            res = None
            if rc is not None and rc.get("type") == SG_TYPE:
                res = _plan_sg(rc, loaded, repo, config)
            res = _plan_sg_rules(plan, changes, loaded, res, repo, config)
            if res is not None:
                results.append(res)
        elif isinstance(c, IamContract):
            rc = by_address.get(c.resource)
            if rc is not None and rc.get("type") == IAM_TYPE:
                results.append(_plan_iam(rc, loaded, repo, config))
        else:
            res = _plan_s3(changes, loaded, repo, config)
            if res is not None:
                results.append(res)
    if config.contracts.destructive:
        for res in destructive.judge_plan(changes, config.contracts.allow_destroy):
            _located(res, repo, config, res.address)
            results.append(res)
    return GateResult(_overall(results), results, "plan")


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
    return _judge(result, loaded.contract, rules, loaded.text)


def _sg_id(plan: dict[str, Any], address: str) -> str | None:
    """The contracted group's id, from the plan's prior state or the group's own change."""
    for rc in plan.get("resource_changes", []):
        if rc.get("address") == address:
            before = rc.get("change", {}).get("before") or {}
            if before.get("id"):
                return str(before["id"])

    def walk(module: dict[str, Any]) -> str | None:
        for r in module.get("resources", []):
            if r.get("address") == address and (r.get("values") or {}).get("id"):
                return str(r["values"]["id"])
        for child in module.get("child_modules", []):
            if found := walk(child):
                return found
        return None

    return walk((plan.get("prior_state") or {}).get("values", {}).get("root_module", {}))


def _config_refs(plan: dict[str, Any], address: str) -> list[str]:
    """References in `security_group_id` of a root-module rule resource's configuration."""
    for r in (plan.get("configuration") or {}).get("root_module", {}).get("resources", []):
        if r.get("address") == address:
            expr = (r.get("expressions") or {}).get("security_group_id") or {}
            return [str(x) for x in expr.get("references", [])]
    return []


def _rule_side(rc: dict[str, Any], side: str) -> list[Rule]:
    v = rc.get("change", {}).get(side) or {}
    if rc.get("type") == "aws_security_group_rule":
        if v.get("type") != "ingress":
            return []
        return rules_from_state([v])
    proto = v.get("ip_protocol")
    ports = (-1, -1) if str(proto) == "-1" else (v.get("from_port"), v.get("to_port"))
    entry = {
        "cidr_blocks": [v["cidr_ipv4"]] if v.get("cidr_ipv4") else [],
        "ipv6_cidr_blocks": [v["cidr_ipv6"]] if v.get("cidr_ipv6") else [],
        "from_port": ports[0],
        "to_port": ports[1],
        "protocol": proto,
    }
    return rules_from_state([entry])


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
    sg_id = _sg_id(plan, c.resource)
    violations: list[str] = []
    unknowns: list[str] = []
    for rc in changes:
        if rc.get("type") not in RULE_TYPES:
            continue
        change = rc.get("change", {})
        after = change.get("after") or {}
        target = after.get("security_group_id") or (change.get("before") or {}).get(
            "security_group_id"
        )
        refs = _config_refs(plan, str(rc.get("address")))
        named = any(r == c.resource or r.startswith(c.resource + ".") for r in refs)
        if named or (target and sg_id and target == sg_id):
            hit = True
        elif target and not (change.get("after_unknown") or {}).get("security_group_id"):
            continue  # a known id that isn't this group
        else:
            hit = False  # can't tell which group it targets
        added = _rule_side(rc, "after")  # empty when the plan deletes the rule
        opens = [d for d in c.must_deny if not deny_holds(added, d)]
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
        if hit and _deletes(rc) and _rule_side(rc, "before"):
            unknowns.append(
                f"{rc.get('address')} removes a separate rule on this group; "
                "check must_allow by hand"
            )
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
    violations, unknowns, needles = iam_gate.judge(loaded.contract, doc or {})
    return _finish(result, loaded, violations, unknowns, needles)


def _plan_s3(
    changes: list[dict[str, Any]], loaded: _Loaded, repo: Path, config: Config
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
    if block is None and not policies:
        return None
    result = ContractResult(c.resource, loaded.rel, "PASS", subject="public access block")
    violations: list[str] = []
    unknowns: list[str] = []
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
    for rc in policies:
        change = rc.get("change", {})
        bucket = str((change.get("after") or change.get("before") or {}).get("bucket"))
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
        for loaded in contracts:
            c = loaded.contract
            if pulumi.split_address(c.resource):
                if not export:
                    try:
                        export.append(pulumi.load_export(repo, config, None))
                    except StageStop as exc:
                        export.append(exc.reason)
                res = _source_pulumi(loaded, repo, config, wanted, export[0])
            elif cdk.split_address(c.resource):
                if not assembly:
                    try:
                        found = stack.enter_context(cdk.assembly(repo, config, None, dry=False))
                        assembly.append(found)
                    except StageStop as exc:
                        assembly.append(exc.reason)
                res = _source_cdk(loaded, repo, config, wanted, assembly[0])
            elif cfn.split_address(c.resource):
                res = _source_cfn(loaded, repo, config, wanted)
            elif isinstance(c, BehaviorContract):
                res = _source_sg(loaded, repo, config, wanted)
            elif isinstance(c, IamContract):
                res = _source_iam(loaded, repo, config, wanted)
            else:
                res = _source_s3(loaded, repo, config, wanted)
            if res is not None:
                results.append(res)
    return GateResult(_overall(results), results, "source")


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
    loaded: _Loaded, repo: Path, config: Config, wanted: set[Path] | None
) -> ContractResult | None:
    c = loaded.contract
    assert isinstance(c, BehaviorContract)
    result = ContractResult(c.resource, loaded.rel, "PASS")
    block = _source_block(repo, config, c.resource)
    if isinstance(block, str):
        if wanted is None:
            result.status, result.reasons = "UNKNOWN", [block]
            return result
        return None
    file_rel, line = block
    result.source_file, result.source_line = file_rel, line
    rtype, name = _type_and_name(c.resource)
    # Separate rule resources beside the group count too, so a rule added in another file
    # can't reopen what the contract denies (#102). An edit to that file brings the contract
    # into scope even when the group's own file wasn't touched.
    found = [
        r for r in _source_rule_resources(repo, (repo / file_rel).parent, name) if r.relevant(c)
    ]
    if not _in_scope(repo, file_rel, wanted) and not any(
        _in_scope(repo, r.file_rel, wanted) for r in found
    ):
        return None
    try:
        sg = parse_security_group(repo / file_rel, line, rtype, name, separate_rules_ok=True)
    except StageStop as exc:
        result.status, result.reasons = "UNKNOWN", [exc.reason]
        return result
    extra = [rule for r in found if r.target == "this" and r.rules for rule in r.rules]
    result = _judge(result, c, sorted({*sg.rules(), *extra}), loaded.text)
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


_RULE_HEADER = re.compile(
    r'^[ \t]*resource[ \t]+"(' + "|".join(RULE_TYPES) + r')"[ \t]+"([^"]+)"[ \t]*\{',
    re.MULTILINE,
)
_TARGET_ATTR = re.compile(r"^[ \t]*security_group_id[ \t]*=[ \t]*(.*?)[ \t]*$", re.MULTILINE)
_SG_ID_REF = re.compile(rf"{SG_TYPE}\.([A-Za-z_][A-Za-z0-9_-]*)\.id")


@dataclass
class _SourceRule:
    """A separate ingress-rule resource found in the group's directory."""

    address: str
    file_rel: str
    line: int
    target: Literal["this", "other", "unknown"]
    rules: list[Rule] | None  # None: not literal values, so PosturaNet can't read them

    def opens(self, c: BehaviorContract) -> list[NetRule]:
        return [d for d in c.must_deny if not deny_holds(self.rules or [], d)]

    def relevant(self, c: BehaviorContract) -> bool:
        if self.target == "other":
            return False
        return self.target == "this" or self.rules is None or bool(self.opens(c))


def _source_rule_resources(repo: Path, directory: Path, group: str) -> list[_SourceRule]:
    out: list[_SourceRule] = []
    for tf in sorted(p for p in directory.glob("*.tf") if p.is_file()):
        text = tf.read_text(encoding="utf-8").replace("\r\n", "\n")
        for m in _RULE_HEADER.finditer(text):
            _, end = block_span(text, m.start())
            body = text[m.start() : end]
            line = text.count("\n", 0, m.start()) + 1
            raw = _TARGET_ATTR.search(body)
            ref = _SG_ID_REF.fullmatch(raw.group(1)) if raw else None
            target: Literal["this", "other", "unknown"] = (
                "unknown" if ref is None else "this" if ref.group(1) == group else "other"
            )
            try:
                rel = tf.resolve().relative_to(repo.resolve()).as_posix()
            except ValueError:
                rel = tf.as_posix()
            rules = _literal_rules(text, line, m.group(1))
            out.append(_SourceRule(f"{m.group(1)}.{m.group(2)}", rel, line, target, rules))
    return out


def _literal_rules(text: str, line: int, rtype: str) -> list[Rule] | None:
    """The rules a separate rule resource adds, or None if any value isn't a literal."""

    def get(path: str) -> Any:
        v = lookup(text, line, path)
        return None if v is ABSENT or v is BLOCK else v

    try:
        if rtype == "aws_security_group_rule":
            kind = get("type")
            if kind != "ingress":
                return [] if kind == "egress" else None
            entry = {
                k: get(k)
                for k in ("cidr_blocks", "ipv6_cidr_blocks", "from_port", "to_port", "protocol")
            }
        else:
            proto = get("ip_protocol")
            all_ports = str(proto) == "-1"
            entry = {
                "cidr_blocks": [c] if (c := get("cidr_ipv4")) else [],
                "ipv6_cidr_blocks": [c] if (c := get("cidr_ipv6")) else [],
                "from_port": -1 if all_ports else get("from_port"),
                "to_port": -1 if all_ports else get("to_port"),
                "protocol": proto,
            }
    except Unsupported:
        return None
    return rules_from_state([entry])


def _source_iam(
    loaded: _Loaded, repo: Path, config: Config, wanted: set[Path] | None
) -> ContractResult | None:
    c = loaded.contract
    assert isinstance(c, IamContract)
    result = ContractResult(c.resource, loaded.rel, "PASS", subject="policy")
    block = _source_block(repo, config, c.resource)
    if isinstance(block, str):
        return _finish(result, loaded, [], [block], []) if wanted is None else None
    file_rel, line = block
    result.source_file, result.source_line = file_rel, line
    path = repo / file_rel
    if not _in_scope(repo, file_rel, wanted):
        return None
    try:
        doc = policy_json(path.parent, path, line)
    except Unsupported as exc:
        return _finish(result, loaded, [], [str(exc)], [])
    violations, unknowns, needles = iam_gate.judge(c, doc)
    return _finish(result, loaded, violations, unknowns, needles)


def _source_s3(
    loaded: _Loaded, repo: Path, config: Config, wanted: set[Path] | None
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
        directory = (repo / config.terraform.root).resolve()
        touched = wanted is None
    else:
        file_rel, line = block
        result.source_file, result.source_line = file_rel, line
        touched = _in_scope(repo, file_rel, wanted)
        text = (repo / file_rel).read_text(encoding="utf-8")
        flags: dict[str, Any] = {}
        for f in FLAG_NAMES:
            try:
                value = lookup(text, line, f)
            except Unsupported as exc:
                unknowns.append(str(exc))
                value = True
            flags[f] = None if value is ABSENT or value is BLOCK else value
        v, u = s3_gate.judge_flags(c, flags)
        violations += v
        unknowns += u
        needles += ["must_block"] * len(v)
        directory = (repo / file_rel).parent
    for pfile, pline, bucket in _bucket_policies(directory):
        if bucket is not None and bucket not in c.exposure:
            continue
        prel = pfile.resolve().relative_to(repo.resolve()).as_posix()
        if not _in_scope(repo, prel, wanted):
            continue
        touched = True
        if result.source_file is None or result.status == "PASS" and not violations:
            result.source_file, result.source_line, result.subject = prel, pline, "bucket policy"
        if bucket is None:
            unknowns.append(f"can't tell which bucket the policy in {prel}:{pline} is for")
            continue
        try:
            doc = policy_json(pfile.parent, pfile, pline)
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
    if isinstance(res, str):
        return _finish(result, loaded, [], [res], []) if wanted is None else None
    file_rel = res.template.path.resolve().relative_to(repo.resolve()).as_posix()
    result.source_file, result.source_line = file_rel, res.line
    if not _in_scope(repo, file_rel, wanted):
        return None
    return _judge_template(result, loaded, res, name)


def _subject(c: AnyContract) -> str:
    if isinstance(c, BehaviorContract):
        return "ingress"
    return "policy" if isinstance(c, IamContract) else "public access block"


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
    if isinstance(target, str):
        return _finish(result, loaded, [], [target], []) if wanted is None else None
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
    try:
        if isinstance(c, BehaviorContract):
            return _judge(result, c, cfn.parse_sg(res).rules(), loaded.text)
        if isinstance(c, IamContract):
            # stops on anything that isn't a literal statement list
            doc = cfn_template.value(cfn.parse_policy(res, name or None).doc)
            if _intrinsic_anywhere(doc):
                return _finish(result, loaded, [], ["the policy uses intrinsic functions"], [])
            violations, unknowns, needles = iam_gate.judge(c, doc)
            return _finish(result, loaded, violations, unknowns, needles)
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


_POLICY_HEADER = re.compile(r'(?m)^[ \t]*resource[ \t]+"aws_s3_bucket_policy"[ \t]+"([^"]+)"')
_BUCKET_ATTR = re.compile(r"(?m)^[ \t]*bucket[ \t]*=[ \t]*(.+?)[ \t]*$")
_BUCKET_REF = re.compile(r"^aws_s3_bucket\.([A-Za-z_][A-Za-z0-9_-]*)\.(?:id|bucket)$")


def _bucket_policies(directory: Path) -> list[tuple[Path, int, str | None]]:
    """(file, line, bucket name or None) for each `aws_s3_bucket_policy` in `directory`."""
    out: list[tuple[Path, int, str | None]] = []
    for tf in sorted(directory.glob("*.tf")):
        text = tf.read_bytes().decode("utf-8").replace("\r\n", "\n")
        for m in _POLICY_HEADER.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            blk = resource_block(text, line)
            attr = _BUCKET_ATTR.search(text, blk.open, blk.end)
            out.append((tf, line, _bucket_name(directory, attr.group(1)) if attr else None))
    return out


def _bucket_name(directory: Path, expr: str) -> str | None:
    if expr.startswith('"') and expr.endswith('"') and "${" not in expr:
        return expr[1:-1]
    ref = _BUCKET_REF.match(expr)
    if ref is None:
        return None
    found = find_resource_block(directory, "aws_s3_bucket", ref.group(1))
    if found is None:
        return None
    try:
        value = lookup(found.file.read_text(encoding="utf-8"), found.line, "bucket")
    except Unsupported:
        return None
    return value if isinstance(value, str) else None


_SEGMENT = re.compile(r"module\.([A-Za-z0-9_-]+)(?:\[[^\]]*\])?\.")


def _type_and_name(address: str) -> tuple[str, str]:
    tail = _SEGMENT.sub("", address)
    rtype, _, name = tail.partition(".")
    return rtype, re.sub(r"\[.*\]$", "", name)


_KNOWN = (SG_TYPE, IAM_TYPE, s3_gate.POLICY_TYPE, *s3_gate.BLOCK_TYPES)


def _source_block(repo: Path, config: Config, address: str) -> tuple[str, int] | str:
    """(file, line) of the resource block for `address`, or why it can't be found."""
    directory = (repo / config.terraform.root).resolve()
    for module in _SEGMENT.findall(address):
        found = find_module_source(directory, module)
        if found is None:
            return f'module "{module}" block not found'
        source, _ = found
        if not is_local_source(source):
            return f'module "{module}" uses a remote source ({source})'
        directory = (directory / source).resolve()
    rtype, name = _type_and_name(address)
    if rtype not in _KNOWN:
        return f"PosturaNet doesn't check {rtype} changes"
    block = find_resource_block(directory, rtype, name)
    if block is None:
        return f'resource "{rtype}" "{name}" not found in this checkout'
    try:
        file_rel = block.file.resolve().relative_to(repo.resolve()).as_posix()
    except ValueError:
        return f"{address} is defined outside the repo"
    return file_rel, block.line
