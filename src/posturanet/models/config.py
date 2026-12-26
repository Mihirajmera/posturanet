"""`.posturanet.yml` (architecture doc section 5). Only the R1 subset is modeled so far.

Unknown keys are errors, not ignored (FR-46).
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator
from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from posturanet.errors import UsageError

CONFIG_FILENAME = ".posturanet.yml"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AwsConfig(_Strict):
    role_arn: str | None = None  # optional; else ambient credentials
    region: str | None = None


class TerraformConfig(_Strict):
    root: str = "."
    backend: Literal["s3", "local"] = "local"
    # Local backend only: path to the state file, relative to the repo root.
    state_path: str | None = None
    binary: str = "terraform"


class ChangeSetPreviewConfig(_Strict):
    # Opt-in control-plane write (NFR-2 exception, docs/design/cfn-changeset-preview.md):
    # create, read and delete a change set, never execute it, under its own role.
    enabled: bool = False
    role_arn: str | None = None


class CloudFormationConfig(_Strict):
    # Offline stack mapping: an `aws cloudformation describe-stack-resources` export.
    stack_resources: str | None = None
    # stack name -> template path, when a logical id appears in more than one template.
    templates: dict[str, str] = Field(default_factory=dict)
    changeset_preview: ChangeSetPreviewConfig = Field(default_factory=ChangeSetPreviewConfig)


class CdkConfig(_Strict):
    # The CDK app directory (holds cdk.json), relative to the repo root; found when unset.
    app: str | None = None
    # A cloud assembly your CI already synthesized from this commit (`cdk synth -o …`).
    # Unset: PosturaNet runs `cdk synth --no-lookups` itself, outside dry runs.
    assembly: str | None = None
    binary: str = "cdk"


class PulumiConfig(_Strict):
    # The Pulumi project directory (holds Pulumi.yaml), relative to the repo root; found when
    # there is exactly one.
    program: str | None = None
    # A `pulumi stack export` of the deployed stack. Required: PosturaNet never runs the
    # Pulumi CLI. State can hold secrets; keep the export out of git.
    stack_export: str | None = None


class FlowLogsConfig(_Strict):
    mode: Literal["logs_insights"] = "logs_insights"
    log_group: str | None = None


class CloudTrailLakeConfig(_Strict):
    # Opt-in (FR-16b): IAM action history from the customer's CloudTrail Lake, for jobs that
    # last ran before IAM's ~400-day last-accessed period. Lake bills per GB scanned.
    enabled: bool = False
    event_data_store: str | None = None  # the event data store's ARN or id
    lookback_days: int = Field(default=730, ge=1, le=3653)


class EvidenceConfig(_Strict):
    flow_logs: FlowLogsConfig = Field(default_factory=FlowLogsConfig)
    # How far back to look. The window starts where the logs do (log group creation or
    # retention, first access-log object), so this reads everything kept, up to 400 days: a job
    # that runs every quarter shows up only if the logs reach back that far.
    window_days: int = Field(default=400, ge=1, le=400)
    min_confidence_for_pr: Literal["high", "medium"] = "medium"
    cloudtrail_lake: CloudTrailLakeConfig = Field(default_factory=CloudTrailLakeConfig)


class ContractsConfig(_Strict):
    dir: str = "posturanet/contracts"
    # FR-55: block plans that delete data or turn off its guards, unless the address (or a
    # glob) is listed here by a human.
    destructive: bool = True
    allow_destroy: list[str] = Field(default_factory=list)
    # FR-61: block changes that newly open access, unless the address is listed here.
    exposure: bool = True
    allow_exposure: list[str] = Field(default_factory=list)


class SynthesisConfig(_Strict):
    rules_quota: int = Field(default=60, ge=1)
    max_prefix_private: int = Field(default=16, ge=8, le=32)
    max_prefix_public: int = Field(default=24, ge=16, le=32)


class ValidationConfig(_Strict):
    timeout_s: int = Field(default=300, ge=10)
    # Terraform plan needs read access to the backend and providers. "required" fails
    # closed without it; "skip" is only for local experiments and never opens a PR.
    plan: Literal["required", "skip"] = "required"
    optional: list[str] = Field(default_factory=lambda: ["tflint", "checkov"])
    allowed_paths: list[str] = Field(default_factory=lambda: ["**"])


class GithubConfig(_Strict):
    repo: str | None = None
    base: str = "main"


class GitlabConfig(_Strict):
    project: str | None = None  # group/name; CI_PROJECT_PATH when unset
    url: str | None = None  # self-managed GitLab; CI_SERVER_URL, else https://gitlab.com
    base: str = "main"


class FreezeWindow(_Strict):
    """No fix PRs are opened or updated from `start` up to `end` (FR-26). UTC ISO-8601."""

    start: datetime
    end: datetime
    reason: str = ""

    @model_validator(mode="after")
    def _check(self) -> FreezeWindow:
        if self.start.tzinfo is None or self.end.tzinfo is None:
            raise ValueError("freeze window times need a time zone, e.g. 2026-12-20T00:00:00Z")
        if self.end <= self.start:
            raise ValueError("freeze window end must be after start")
        return self


class DeliveryConfig(_Strict):
    provider: Literal["github", "gitlab"] = "github"
    github: GithubConfig = Field(default_factory=GithubConfig)
    gitlab: GitlabConfig = Field(default_factory=GitlabConfig)
    labels: list[str] = Field(default_factory=lambda: ["posturanet", "security"])
    max_open_prs: int = Field(default=5, ge=1)
    freeze_windows: list[FreezeWindow] = Field(default_factory=list)


class DetectorConfig(_Strict):
    # vendor rule id -> PosturaNet control (FR-4d). PosturaNet ships no such table.
    rules: dict[str, str] = Field(default_factory=dict)


class DetectorsConfig(_Strict):
    wiz: DetectorConfig = Field(default_factory=DetectorConfig)
    orca: DetectorConfig = Field(default_factory=DetectorConfig)
    prisma: DetectorConfig = Field(default_factory=DetectorConfig)

    def rules(self) -> dict[str, dict[str, str]]:
        return {"wiz": self.wiz.rules, "orca": self.orca.rules, "prisma": self.prisma.rules}


class OutcomeShareConfig(_Strict):
    # Opt-in (FR-45a, golden rule 6). No default endpoint: the customer names it
    # (receiver/README.md).
    enabled: bool = False
    endpoint: str | None = Field(default=None, pattern=r"^https://\S+$")


class Config(_Strict):
    version: Literal[1] = 1
    aws: AwsConfig = Field(default_factory=AwsConfig)
    # auto: CDK when the repo has a cdk.json and no .tf files; else Pulumi when it has a
    # Pulumi.yaml and no .tf files; else CloudFormation when a stack-resources export is
    # given, or the repo has templates and no .tf files.
    iac: Literal["auto", "terraform", "cloudformation", "cdk", "pulumi"] = "auto"
    terraform: TerraformConfig = Field(default_factory=TerraformConfig)
    cloudformation: CloudFormationConfig = Field(default_factory=CloudFormationConfig)
    cdk: CdkConfig = Field(default_factory=CdkConfig)
    pulumi: PulumiConfig = Field(default_factory=PulumiConfig)
    evidence: EvidenceConfig = Field(default_factory=EvidenceConfig)
    contracts: ContractsConfig = Field(default_factory=ContractsConfig)
    synthesis: SynthesisConfig = Field(default_factory=SynthesisConfig)
    validation: ValidationConfig = Field(default_factory=ValidationConfig)
    delivery: DeliveryConfig = Field(default_factory=DeliveryConfig)
    detectors: DetectorsConfig = Field(default_factory=DetectorsConfig)
    outcome_share: OutcomeShareConfig = Field(default_factory=OutcomeShareConfig)

    @model_validator(mode="after")
    def _share_endpoint(self) -> Config:
        if self.outcome_share.enabled and not self.outcome_share.endpoint:
            raise ValueError(
                "outcome_share.enabled needs outcome_share.endpoint (an https:// URL); "
                "PosturaNet ships no default endpoint"
            )
        return self

    @model_validator(mode="after")
    def _lake_store(self) -> Config:
        lake = self.evidence.cloudtrail_lake
        if lake.enabled and not lake.event_data_store:
            raise ValueError("evidence.cloudtrail_lake.enabled needs event_data_store (ARN or id)")
        return self

    @model_validator(mode="after")
    def _changeset_role(self) -> Config:
        preview = self.cloudformation.changeset_preview
        if preview.enabled and not preview.role_arn:
            raise ValueError("cloudformation.changeset_preview.enabled needs its own role_arn")
        if preview.enabled and preview.role_arn == self.aws.role_arn:
            raise ValueError(
                "cloudformation.changeset_preview.role_arn must differ from aws.role_arn; "
                "the read-only role stays read-only"
            )
        return self


def load_config(repo: Path) -> tuple[Config, Path | None]:
    """Load `.posturanet.yml` from the repo root, or defaults when it's absent."""
    path = repo / CONFIG_FILENAME
    if not path.is_file():
        return Config(), None
    try:
        data = YAML(typ="safe").load(path.read_text(encoding="utf-8")) or {}
    except (YAMLError, UnicodeDecodeError, RecursionError) as exc:
        raise UsageError(f"{CONFIG_FILENAME} is not valid YAML: {exc}") from exc
    try:
        return Config.model_validate(data), path
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in err['loc'])}: {err['msg']}" for err in exc.errors()
        )
        raise UsageError(f"{CONFIG_FILENAME} is invalid: {problems}") from exc
