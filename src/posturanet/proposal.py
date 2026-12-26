"""Everything a validated fix carries into delivery, the PR body and MCP responses."""

from __future__ import annotations

from dataclasses import dataclass, field

from posturanet.models import (
    BehaviorContract,
    Confidence,
    Diff,
    Finding,
    Location,
    Observations,
    ReportStatus,
    ValidationReport,
)
from posturanet.synth.sg_z3 import Synthesis
from posturanet.validate.invariants import unconfirmed


@dataclass
class Proposal:
    finding: Finding
    location: Location
    observations: Observations
    contract: BehaviorContract
    contract_file: str  # repo-relative
    contract_text: str | None  # new YAML to commit, or None when an approved contract is used
    synthesis: Synthesis
    diff: Diff
    report: ValidationReport
    idempotency_key: str
    unknowns: list[str] = field(default_factory=list)

    @property
    def issue(self) -> str:
        from posturanet.deliver.idempotency import issue  # deliver imports this module

        return issue(self.finding.control_id, self.location.address)

    @property
    def needs_review(self) -> bool:
        return bool(self.contract.needs_review)

    @property
    def draft(self) -> bool:
        """An internet source still needs a person, so the PR opens as a draft (#110)."""
        return bool(unconfirmed(self.contract))

    @property
    def risk(self) -> str:
        if (
            self.observations.confidence is Confidence.HIGH
            and not self.needs_review
            and not self.contract.not_kept
        ):
            return "low"
        if self.observations.confidence in (Confidence.HIGH, Confidence.MEDIUM):
            return "medium"
        return "high"

    @property
    def disruption(self) -> str:
        # Every must_allow source stays allowed by construction, but a source left out as a
        # likely scanner (not_kept) may be a rare real client, and medium evidence can miss some.
        if self.observations.confidence is not Confidence.HIGH or self.contract.not_kept:
            return "possible"
        return "none"

    @property
    def validated(self) -> bool:
        return self.report.status is ReportStatus.PASS
