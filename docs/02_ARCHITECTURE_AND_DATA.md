# PosturaNet: Architecture and Data

| | |
|---|---|
| Version | 1.0 |
| Date | 2026-11-02 |
| Status | Active. This is the source of truth for *how* PosturaNet is built. |
| Related | [01_PRD.md](01_PRD.md) (what) · [04_DESIGN_SYSTEM.md](04_DESIGN_SYSTEM.md) (output formats) · [../AGENTS.md](../AGENTS.md) (rules for agents) |

> **Core rule:** deterministic code and explicit policy decide what runs. No LLM is called today (§8.3); if one is added, it may only explain. "Unknown" is a valid result. Every failure path fails closed.

---

## 1. System context

![Where PosturaNet runs](media/diagram-trust.svg)

```
            ┌──────────────── customer environment ────────────────┐
 Security   │                                                       │
 Hub ──────►│  EventBridge ─► GitHub repository_dispatch            │
            │                         │                             │
 Engineer ─►│  CLI / Claude skill / MCP ──┐     GitHub Actions runner│
            │                             ▼              ▼          │
            │                     ┌──────── posturanet agent ──────┐│
            │   read-only role ──►│ core (OSS) + pro (licensed)    ││
            │                     │                                ││
            │                     └───────┬───────────────┬────────┘│
            │                             ▼               ▼         │
            │                      GitHub PR/check   evidence files │
            └─────────────────────────────┬───────────────────────────┘
                                          │ license verification is OFFLINE
                                          ▼ (opt-in outcome share only, FR-45a)
                              PosturaNet outcome receiver (receiver/)
```

**Trust boundary:** everything inside the box belongs to the customer. PosturaNet hosts only the license service. No customer data crosses the boundary (NFR-3). The one opt-in exception is the outcome share (§11): five fields, no identifiers.

## 2. Pipeline

![The PosturaNet pipeline](media/diagram-pipeline.svg)

```
ingest ─► locate ─► evidence ─► contract ─► synthesize ─► validate ─► deliver ─► verify ─► record
  │         │          │           │            │             │           │          │         │
 Finding  Location  Observations Contract     Diff        Validation    PR       Outcome  Evidence
                                                          Report                          (pro)
```
Each stage is a pure function of its inputs plus read-only I/O, and returns either a result or a `StageStop(reason, next_steps)`. A `StageStop` ends the run with **no PR**, and the reason is printed using the design-system format.

| Stage | Module | Input → Output | Stops when |
|---|---|---|---|
| ingest | `posturanet.ingest` | ASFF / OCSF (Security Hub, Prowler) / Checkov / Trivy / Security Hub remediation plans / manual → `Finding` | Required fields missing, not a FAIL finding, several fixable controls, unsupported control |
| locate | `posturanet.locate` | `Finding` + repo + state → `Location` | No match, remote module, resource declared more than once, drift, ambiguous with low confidence |
| evidence | `posturanet.evidence` | `Location` + window → `Observations` | Confidence `none` (report-only) |
| contract | `posturanet.contracts` | `Observations` (+ approved contract) → `BehaviorContract` | Unapproved rare sources in auto mode |
| synthesize | `posturanet.synth` | contract + current config → `Diff` | UNSAT (no rule set satisfies the contract), quota exceeded |
| validate | `posturanet.validate` | `Diff` → `ValidationReport` | Any required check fails or is INCOMPLETE |
| deliver | `posturanet.deliver` | report + diff → PR / check run | Not authorized, rate limit, freeze window, duplicate |
| verify | `posturanet.verify` | PR + deploy ref → `Outcome` | n/a (sets REGRESSED / UNKNOWN) |
| record | `posturanet.record` (+ pro `evidence_pack`) | `Outcome` → run record / `EvidenceRecord` | n/a |

## 3. Repository layout

```
posturanet/                         # FSL-1.1-ALv2 (this folder; becomes its own public repo at launch)
  AGENTS.md  CLAUDE.md  README.md  CHANGELOG.md  pyproject.toml
  docs/  01_PRD.md  02_ARCHITECTURE_AND_DATA.md  04_DESIGN_SYSTEM.md
  src/posturanet/
    __init__.py  __main__.py
    models/       finding.py  location.py  observations.py  contract.py
                  diff.py  validation.py  safety_contract.py  outcome.py  config.py
    ingest/       asff.py  ocsf.py  iac.py  plans.py  vendors.py  manual.py
    locate/       backend.py  tfstate.py  hcl_index.py  codeowners.py  drift.py
    evidence/     flowlogs.py  cloudtrail.py  last_accessed.py  s3_access.py  confidence.py  periodicity.py
    contracts/    builder.py  loader.py  store.py
    synth/        sg_z3.py  iam_z3.py  s3_rules.py  hcl_render.py  templates/
    configfix/    catalog.json  catalog.py  hcl_attrs.py  validate.py  pr.py   # attribute fixes (§14.1)
    s3fix/        __init__.py  evidence.py  contract.py  pr.py                 # S3 public access (§14.2)
    iamfix/       __init__.py  doc.py  shrink.py  evidence.py  contract.py  validate.py  pr.py   # IAM least privilege (§14.3)
    validate/     runner.py  tf.py  plan_scope.py  invariants.py  recheck.py  guardrails.py
    deliver/      github.py  pr_body.py  check_run.py  idempotency.py
    verify/       postmerge.py  revert.py  iam_signals.py
    record/       run_record.py
    llm/          (planned, not built: FR-19, §8.3)
    licensing/    verify.py  features.py
    aws/          session.py  readonly.py  remediation_plans.py   # read-only API allowlist (NFR-2)
    cfn/          template.py  locate.py  params.py  edit.py  validate.py    # CloudFormation and SAM (§14.4)
    cdk/          app.py  source.py  validate.py                  # AWS CDK, TypeScript and Python (§14.5)
    pulumi/       stack.py  source.py  yaml_source.py  model.py  validate.py  # Pulumi, TS, Python, Go, YAML (§14.6)
    output/       console.py  symbols.py            # design-system rendering
    cli/          app.py
    mcp/          server.py
  action/         action.yml  entrypoint.sh
  .claude-plugin/     marketplace.json                # Claude Code marketplace: /plugin marketplace add Mihirajmera/posturanet
  plugin/             .claude-plugin/plugin.json  skills/posturanet/SKILL.md   # the Claude Code plugin
  integrations/       github/  claude-code/  agents/<agent>/   # CI check; MCP + rule per coding agent (agents/RULES.md is the shared text)
  tests/          unit/  integration/  fixtures/
  bench/          cases.py  s3.py  iam.py  common.py  run.py  README.md  RESULTS.md
posturanet-pro/                     # private, commercial; imports posturanet.*; never imported by core
  src/posturanet_pro/  living/  gate/  triggers/  evidence_pack/  policy/  automerge/  connectors/  slack/
```

**Dependency rule:** `core` must never import `posturanet_pro`. Pro features register through entry points (`posturanet.plugins`) and are loaded only if the license enables them.

## 4. Technology choices

| Concern | Choice | Notes |
|---|---|---|
| Language | Python 3.11+ | Matches the existing backend and reuses its code |
| Packaging | `pyproject.toml` (hatchling), `src/` layout | `pip install posturanet` / `pipx` |
| CLI | Typer + Rich | Rich renders the design-system output and honours `NO_COLOR` |
| Models | Pydantic v2 | JSON Schema export for the contract and evidence formats |
| HCL | python-hcl2 | Parse `.tf`. Line numbers via a regex fallback index. |
| Solver | z3-solver | Synthesis and invariants |
| AWS | boto3 through the `aws/readonly.py` wrapper | Only allowlisted read calls |
| GitHub | REST via httpx | PRs, check runs, contents. Auth uses `GITHUB_TOKEN` in Actions. |
| YAML | ruamel.yaml (round-trip, keeps comments) | Contracts are human-edited |
| Crypto | cryptography (Ed25519) | License keys and evidence signing |
| Templates | Jinja2 | HCL render, PR body |
| Git | Customer's `git` binary, optional | `diff --name-only`, `ls-files`, `show HEAD:<file>`, read-only, for source checks (FR-61) and for scripts an agent runs |
| Terraform | Customer's `terraform` binary (≥1.5) | `fmt`, `validate`, `plan -out`, `show -json` |
| Lint | tflint, checkov (optional, detected) | Missing tool → INCOMPLETE, unless config marks it optional |
| Tests | pytest, hypothesis (property tests for synthesis), moto (AWS fakes), respx (GitHub fakes) | |
| MCP | Official Python MCP SDK, stdio transport | |

Reuse from `postura-backend` is described in §13. **Don't** pull in FastAPI, Celery, SQLAlchemy or Redis.

## 5. Configuration: `.posturanet.yml`

```yaml
version: 1
aws:
  role_arn: arn:aws:iam::123456789012:role/PosturaNetReadOnly   # optional; else ambient creds
  region: us-east-1
iac: auto                          # auto | terraform | cloudformation | cdk | pulumi (auto: CDK with a cdk.json
                                   # and no .tf files; else CloudFormation with a stack-resources
                                   # export, or templates and no .tf files)
cdk:
  app: infra/                      # dir holding cdk.json; found when there is exactly one
  assembly: cdk.out                # a cloud assembly CI synthesized from this commit; unset: cdk synth
  binary: cdk
pulumi:
  program: infra/                  # dir holding Pulumi.yaml; found when there is exactly one
  stack_export: stack.json         # `pulumi stack export` of the deployed stack (required; keep out of git)
cloudformation:
  stack_resources: stack-resources.json   # offline: `aws cloudformation describe-stack-resources` export
  templates: { network: templates/network.yaml }   # stack -> template, only when a logical id is ambiguous
  changeset_preview:               # opt-in NFR-2 exception; off by default
    enabled: false
    role_arn: arn:aws:iam::123456789012:role/PosturaNetChangeSetPreview   # required when on; not aws.role_arn
terraform:
  root: infra/                     # working dir(s) with backend config
  backend: s3                      # s3 | local (tests)
  state_path: terraform.tfstate     # local backend only, relative to repo root; --state overrides
  binary: terraform
evidence:
  flow_logs: { mode: logs_insights, log_group: /vpc/flowlogs }
  window_days: 400                 # look-back cap; the window starts where the logs start
  min_confidence_for_pr: medium     # high | medium   (low/none never open PRs)
  cloudtrail_lake:                  # FR-16b, opt-in IAM history; off by default
    enabled: false
    event_data_store: arn:aws:cloudtrail:us-east-1:123456789012:eventdatastore/EXAMPLE
    lookback_days: 730
contracts:
  dir: posturanet/contracts
  allow_destroy: []          # FR-55: addresses (globs) a human approved to delete
  allow_exposure: []         # FR-61: addresses (globs) a human approved to open up
delivery:
  provider: github                 # or gitlab (FR-27a): merge requests on gitlab.com or self-managed
  github: { repo: acme/infra, base: main }
  gitlab: { project: acme/infra, url: https://gitlab.com, base: main }
  max_open_prs: 5
  freeze_windows:              # FR-26: no fix PRs opened or updated inside a window (UTC)
    - start: "2026-12-20T00:00:00Z"
      end: "2027-01-04T00:00:00Z"
      reason: year-end change freeze
  labels: [posturanet, security]
detectors:                         # FR-4d: vendor rule id -> control; PosturaNet ships no table
  wiz:    { rules: { "<wiz rule id>": EC2.19 } }
  orca:   { rules: { "S3 bucket allows public access": S3.8 } }   # Orca's rule id is its AlertType
  prisma: { rules: { "<prisma policy id>": S3.8 } }
validation:
  timeout_s: 300
  plan: required                   # required | skip
  optional: [tflint, checkov]
  allowed_paths: ["**"]
outcome_share:                      # opt-in (FR-45a); off by default
  enabled: false
  endpoint: null                    # https:// URL; required when enabled, no default
```
Validated by `models/config.py`. An unknown key is an error, not ignored; `tests/unit/test_docs_config.py` validates this example.

Not built yet, so not accepted: multi-account and multi-region lists, an `llm` section, and a license heartbeat. The license key comes from `POSTURANET_LICENSE` or `~/.posturanet/license` and is checked offline; nothing is sent.

## 6. Data models

All models are Pydantic v2, serialized as JSON (machine) or YAML (human-edited contracts). Schemas are exported to `docs/schemas/*.json` by `posturanet schema export`.

### 6.1 Finding (OCSF-aligned)
```json
{
  "finding_id": "arn:aws:securityhub:us-east-1:123456789012:subscription/aws-foundational-security-best-practices/v/1.0.0/EC2.19/finding/abc",
  "source": "securityhub",
  "control_id": "EC2.19",
  "title": "Security groups should not allow unrestricted access to ports with high risk",
  "severity": "HIGH",
  "resource": { "type": "AwsEc2SecurityGroup", "id": "sg-0a91f3c2", "arn": "arn:aws:ec2:us-east-1:123456789012:security-group/sg-0a91f3c2",
                "account": "123456789012", "region": "us-east-1" },
  "fix_type": "sg_ingress",
  "observed_at": "2026-10-27T08:00:00Z",
  "provenance": { "raw_sha256": "…", "schema": "asff-2018-10-08" }
}
```
From Prowler (`prowler aws --output-formats json-ocsf`), the same finding has `source: "prowler"`, the Prowler finding uid as `finding_id`, `schema: "ocsf-<version>"`, and the control from `unmapped.compliance` (`AWS-Foundational-Security-Best-Practices`) or, failing that, `ingest/prowler_checks.json` (generated from Prowler's compliance data by `scripts/update_prowler_map.py`). OCSF compliance findings give it in `compliance.control`. A check that maps to two controls PosturaNet fixes stops (no guessing), unless both make the identical change (twin controls such as ES.1 and OpenSearch.1), when the first is used.

Checkov and Trivy findings carry `resource.address` (a Terraform address) and `resource.id` holds the address until `locate.resolve_address` reads the deployed id and ARN from the state (for `aws_security_group_rule` and `aws_s3_bucket_public_access_block`, the group or bucket it belongs to). Check ids map to controls in `ingest/iac_checks.json`; a catalog control only counts for resource types it has rows for, twin controls with the same change use the first, and any other tie stops the run.

Security Hub writes OCSF too. `get-findings-v2` output (`{"Findings": [...]}`, which is also ASFF's key, so the items decide) and EventBridge "Findings Imported V2" events (`detail.findings`) are unwrapped first. A compliance finding's result is `compliance.status`; only `Fail` is fixable. An exposure finding (class 2004 from "Security Hub Exposure Detection") isn't fixed directly: its `finding_info.related_events` entries of type `Finding` are titled `<control> <title>`, and the stop reason names them.

Remediation plans (FR-4c, `ingest/plans.py`) come from `GetRemediationsV2`. `posturanet findings pull-plans` (`aws/remediation_plans.py`) writes `{"PosturaNetRemediationPlans": "1", "Plans": [...]}`, each plan with its `Exposures` (`ListExposuresByRemediationV2`) and `ExposureFindings` (`GetFindingsV2` by `metadata.uid`). A plan becomes one `Finding`: `finding_id` = `TargetUid`, the resource from `Resource.Id` (an ARN), severity from `Priority`, and `control_id` from the exposure findings' linked controls: the attribute-fix controls sharing the most common Terraform resource type, joined with `+` (`RDS.2+RDS.8`). `configfix.catalog.fixes_for` merges such an id into one row per resource type (changes concatenated, conflicting values refuse to merge, `risk` medium if any part is), so validate and deliver run unchanged and one plan is one PR. With no attribute fixes the first evidence fix runs alone; controls left out are named in the title. Resolved plans and plans with no supported control are listed with the reason. The plan's guidance and Terraform example are stored as data and never shape the change.
Wiz, Orca and Prisma Cloud exports (FR-4d, `ingest/vendors.py`) become a `Finding` with `source` `wiz | orca | prisma`, `finding_id` `<vendor>:<alert id>`, `schema` `<vendor>-json`, and the resource from Wiz `entitySnapshot.providerId` (an ARN, split as for OCSF; `subscriptionExternalId`, `region`), Prisma Cloud `resource.id` / `accountId` / `regionId`, or Orca `Inventory` name and `CloudAccount` name (used as the account only when it is 12 digits; Orca gives no region). The vendor rule id is Wiz `sourceRule.id`, Prisma Cloud `policyId`, Orca `AlertType`. `control_id` is the customer's mapping (`detectors.<vendor>.rules`), else the one supported control (fix or runbook) the export names under an FSBP or CIS AWS framework, read as a Security Hub control id at the start of a Wiz sub-category title or in a Prisma Cloud `requirementId`/`sectionId`; CIS section numbers such as `5.2` are not control ids and never map. Unmapped, `control_id` is the vendor rule id, `fix_type` is `unsupported`, and `Entry.reason` states the missing mapping, so the outcome is `none` with that reason. Field paths come only from public sources cited in the module: Palo Alto Networks' `Alerts.json` OpenAPI spec, and the public Cortex XSOAR Wiz and Orca integrations (the vendors' own references need a login). No vendor documents its CSV columns, so a CSV file is refused, not parsed.

`fix_type` ∈ `sg_ingress | s3_public | iam_least_privilege | unsupported`, mapped from `control_id` by `ingest/controls.json` (JSON so the core needs no extra parser at import time).

### 6.2 Location
```json
{ "address": "module.bastion.aws_security_group.this", "file": "infra/modules/bastion/main.tf", "line": 42,
  "module_path": ["bastion"], "state_source": "s3://acme-tf/prod/net.tfstate", "owners": ["@acme/platform"],
  "drift": false, "confidence": "high", "reasoning": ["id matched in state", "module source local: ./modules/bastion"],
  "alternatives": [] }
```
`drift` is `true | false | null`. `null` means "not checked" and must never be read as "no drift". R1 sets it from the state's `ingress` attributes before synthesis (mismatch → stop) and re-checks it against the plan's `before` values during validation. Locate gives `confidence: medium` when no CODEOWNERS rule matches.

### 6.3 Observations
```json
{ "resource_address": "…", "kind": "network", "source": "vpc_flow_logs",
  "window": { "from": "2026-08-01", "to": "2026-10-28", "days": 89, "coverage_ratio": 0.97, "max_gap_hours": 6 },
  "items": [ { "cidr": "10.0.0.0/16", "port": 22, "proto": "tcp", "count": 18204,
               "first_seen": "…", "last_seen": "…", "period": "daily", "hours_histogram": [ … 24 ints … ] } ],
  "confidence": "high" }
```
**Confidence rules (FR-12):**
| Level | Rule |
|---|---|
| high | ≥ 60 days, coverage_ratio ≥ 0.95, max_gap_hours ≤ 24 |
| medium | 14–59 days, coverage_ratio ≥ 0.90 |
| low | < 14 days, or coverage below the medium threshold |
| none | Logs disabled, inaccessible, or no data for the target |

**Periodicity:** `daily` (seen on ≥ 70% of days), `weekly` (a consistent weekday), `monthly` (a consistent day of month), `rare` (≤ 3 distinct days), `one_off` (1 day). `rare` and `one_off` items get `needs_review: true`.

**Where a source goes in the draft contract** (`contracts/builder.py: place`):

| Source | Goes to |
|---|---|
| Internal (RFC 1918 etc.), regular | `must_allow` |
| Internal, rare or one-off | `needs_review` (kept, labeled) |
| Internet, rare or one-off | `not_kept`, reason "likely a scanner" |
| Internet, average under 2,000 bytes per flow | `not_kept`, reason "scan-sized flows" |
| Any other internet source | `needs_review`, reason "confirm who owns it"; the PR is a draft and the contract check UNKNOWN until a person decides (#110) |

`not_kept` sources are left out of the fix and listed in the PR. A human keeps one by moving it to `must_allow`; regeneration keeps that choice. Byte counts are optional: without them only the rare/one-off rule applies.

### 6.4 BehaviorContract (YAML in repo: `posturanet/contracts/<sanitized-address>.yaml`)
```yaml
schema: posturanet.contract/v1
resource: module.bastion.aws_security_group.this
account: "123456789012"
region: us-east-1
kind: network
observed:
  source: vpc_flow_logs
  window: { from: 2026-08-01, to: 2026-10-28, days: 89 }
  confidence: high
must_allow:
  - { cidr: 10.0.0.0/16,    port: 22, proto: tcp, period: daily, owner: vpn }
  - { cidr: 203.0.113.7/32, port: 22, proto: tcp, period: "daily@02:00Z", owner: partner-sftp, ref: SEC-412 }
must_deny:
  - { cidr: 0.0.0.0/0, port: 22, proto: tcp }
  - { cidr: "::/0",    port: 22, proto: tcp }
needs_review:
  - { cidr: 10.0.40.5/32, port: 22, proto: tcp, period: one_off, reason: "seen on 1 day(s)" }
not_kept:                # left out of the fix; move one to must_allow to keep it
  - { cidr: 198.51.100.23/32, port: 22, proto: tcp, period: one_off, reason: "internet source seen on 1 day(s); likely a scanner" }
unknown_risk: "behavior rarer than once per 89 days is not observed"
status: draft            # draft | approved
approved_by: null
approved_at: null
generated_by: posturanet 0.1.0
```
IAM contracts use `must_allow: [{action, resource}]` and `must_deny: [{action_pattern}]`. S3 contracts use `must_allow: [{principal|origin, operation}]`.

**Default `must_deny` invariants** per fix type are defined in `contracts/invariants.yaml`, e.g. SG: no `0.0.0.0/0` or `::/0` on ports 22, 3389, 3306, 5432, 1433, 6379, 9200, 27017.

### 6.5 Diff
```json
{ "files": [ { "path": "infra/modules/bastion/main.tf", "unified_diff": "…" } ],
  "target_address": "module.bastion.aws_security_group.this", "sha256": "…", "generator": "template:sg_ingress@1" }
```

### 6.6 ValidationReport
```json
{ "status": "PASS",   // PASS | FAIL | INCOMPLETE
  "checks": [ { "id": "fmt", "required": true, "result": "pass", "detail": "" },
              { "id": "plan_scope", "required": true, "result": "pass", "detail": "1 to change, 0 to add, 0 to destroy; only target" },
              { "id": "invariants", "required": true, "result": "pass", "detail": "z3: 4/4 hold", "model_scope": "SG+NACL eval for target ENIs" },
              { "id": "recheck", "required": true, "result": "pass", "detail": "EC2.19 would pass on planned config" },
              { "id": "checkov", "required": false, "result": "skipped", "detail": "checkov not installed" } ] }
```
Status is PASS only if every required check passes. Any required check that is `error` or `skipped` → INCOMPLETE (no PR).

### 6.7 SafetyContract (rendered into the PR)
```yaml
finding: securityhub/EC2.19 sg-0a91f3c2
resource: module.bastion.aws_security_group.this  # infra/modules/bastion/main.tf:42
owner: "@acme/platform"
evidence: { source: vpc_flow_logs, window: 89d, confidence: high }
change: "ingress 0.0.0.0/0:22 -> [10.0.0.0/16:22, 203.0.113.7/32:22]"
preconditions: [no drift on target, flow logs coverage >= 95%]
invariants:
  - { id: deny-internet-22,  result: PASS, method: z3 }
  - { id: allow-observed,    result: PASS, method: z3 }
  - { id: plan-scope,        result: PASS, method: terraform-plan }
  - { id: finding-recheck,   result: PASS, method: check:EC2.19 }
disruption: none        # none | possible | restart | replacement; possible whenever a source was left out (not_kept)
risk: low               # low | medium | high
residual_risk: ["sources active less than once per 89 days may be missed"]
unknowns: []
post_merge: { recheck: true, watch: flowlog_reject_from_must_allow (left-out sources reported, not reverted), window: 192h, on_regression: revert_pr }   # window: evidence-sized, 72h-840h (FR-32)
status: VALIDATED
model_scope: "Z3 models SG and NACL rule evaluation for the target ENIs only. Routing, proxies and app behavior are out of scope."
```

### 6.8 Outcome and state machine
```
PROPOSED → VALIDATED → OPENED → MERGED → APPLIED → CONFIRMED
   │           │          │        │        │
   └► STOPPED  └► FAILED  └► REJECTED       └► REGRESSED → REVERTED
                                    (any) ─► UNKNOWN
```
```json
{ "outcome_id": "out_01J…", "finding_id": "…", "idempotency_key": "…", "state": "CONFIRMED",
  "pr": "acme/infra#412", "merge_sha": "…", "applied_at": "…", "confirmed_at": "…",
  "history": [ { "state": "OPENED", "at": "…" } ] }
```
Outcomes are stored in the repo at `posturanet/outcomes/<yyyy>/<outcome_id>.json` (committed by the PR branch or a bot commit) and in GitHub Actions artifacts. There is no external database.

### 6.9 EvidenceRecord (pro)
```json
{ "schema": "posturanet.evidence/v1", "id": "ev_…", "outcome_id": "out_…", "finding_id": "…",
  "control": "EC2.19", "fix_type": "sg_ingress", "address": "aws_security_group.bastion",
  "controls": ["SOC2:CC6.6", "ISO27001:A.8.20", "CIS-AWS-3.0:5.2", "NIST-800-53r5:SC-7"], "mapping_version": "2026-11",
  "pr": "acme/infra#412", "merge_sha": "…", "checks": [ { "id": "recheck", "result": "ok" } ],
  "agent_version": "0.5.0", "verified_at": "2026-10-31T09:00:00Z",
  "prev_hash": "…", "key_id": "acme-evidence-2026", "hash": "…", "signature": "ed25519:…" }
```
One record per CONFIRMED `verify` run (`posturanet evidence record run.json`), as JSON Lines at `posturanet/evidence/<yyyy>.jsonl`. `outcome_id = "out_" + sha256(pr "@" merge_sha)[:20]`; a fix is recorded once. `hash = sha256(canonical_json(record without hash, signature))`, `prev_hash` is the previous record's hash (`""` for the first), and the Ed25519 signature covers `hash`. The key is the **customer's** (`posturanet evidence keygen`): private half outside git, public half at `posturanet/evidence/keys/<key_id>.pub`, so `posturanet evidence verify` (free) detects an edit, deletion, reorder or foreign signature offline. Controls are mapped per fix type (FR-36, versioned by `mapping_version`); attribute fixes carry only their Security Hub control for now. Export is OSCAL 1.1.2 `assessment-results` plus a Markdown summary, and refuses when the chain doesn't verify.

### 6.10 RunRecord (NFR-9)
Every run writes `run.json` (as an Actions artifact or to `.posturanet/runs/` locally): agent version, config hash, input hashes, stage results, stop reason, durations, license tier (no key material).

### 6.11 License key
```
key = base64url(payload_json) + "." + base64url(ed25519_signature(payload_json))
payload = { "lic_id": "lic_…", "org": "acme", "tier": "team", "features": ["triggers","gate","living","slack"],
            "accounts_max": 5, "contracts_max": null, "iat": 1761955200, "exp": 1793491200 }
```
The public key is embedded in `licensing/verify.py`. Rotation is supported with a `kid` list.

## 7. Evidence collectors

### 7.1 Flow logs (SG)
1. Resolve the ENIs attached to the SG and their private IPv4/IPv6 addresses: `ec2:DescribeNetworkInterfaces` (filter `group-id`).
2. Query, scoped to those ENIs, the inbound ACCEPT records, and the window. Inbound means `dstAddr` is one of the ENIs' own addresses. `flowDirection` is **not** used: it exists only in custom log formats, and Logs Insights auto-parses only the default format, so filtering on it would silently return no inbound flows and make every rule look unused. A row that can't be parsed stops the run instead of being dropped. The window starts at the later of the log group's creation and its retention limit (`DescribeLogGroups`), so hours before logs could exist are not counted as gaps; if that call fails the full window is kept.
```
fields srcAddr, dstAddr, dstPort, protocol, action, bytes, @timestamp
| filter interfaceId in [<enis>] and action = "ACCEPT" and dstAddr in [<eni ips>]
| stats count(*) as n, sum(bytes) as b by srcAddr, dstPort, protocol, datefloor(@timestamp, 1h) as hour
```
R1 reads the default flow-log format only. With a custom format the fields aren't parsed, the coverage query finds nothing, and confidence is `none` (fail closed).
3. Aggregate client-side into per-source rows and an hourly histogram, then compute periodicity.
4. Collapse source IPs into CIDRs only through synthesis (§8), never in evidence.
5. Coverage: compare the hours that have any record for the ENIs against the window. Gaps lower the confidence.

Athena mode uses the equivalent SQL with partition pruning (`year/month/day`). Query cost guardrail: refuse if the estimated scan exceeds `evidence.max_scan_gb` (default 50).

### 7.2 Last-accessed (IAM, R2, FR-16)
`iamfix/evidence.py`. `GetPolicy` (age), `ListEntitiesForPolicy` (principals), `GenerateServiceLastAccessedDetails` on the policy ARN with `Granularity=ACTION_LEVEL`, then `GetServiceLastAccessedDetails` until done. A tracked action with a last-accessed time was used; a used service without action-level data is a blocker. Confidence comes from the policy's age (60+ days high, 14+ medium, else low); no principals → none. With `evidence.cloudtrail_lake` on (FR-16b), one Lake SQL query (`StartQuery`, then `GetQueryResults` pages) returns the last call of each `eventSource`/`eventName` by the policy's roles (`sessionIssuer.userName`) and users over `lookback_days`; names are checked against IAM's name characters before they go in the query. `with_history` adds that use to the report and never removes any, so a miss leaves today's evidence; the source becomes `iam_last_accessed+cloudtrail_lake`.
Not covered: data-plane actions (hence the `reviewed_services` gate), `iam:PassRole` (never tracked; a removed wildcard covering it is a blocker until a human keeps it or reviews `iam`), use older than the tracking period, and resource-level scope. Denied attempts count as access, so the kept set can be larger than needed (never smaller); the PR lists this as an unknown.

Offline export (`--evidence-file`): `{"policy_arn", "created", "principals", "services": [{"namespace", "last_accessed", "action_level", "actions": [{"name", "last_accessed"}]}]}`.

Verify (`verify/iam_signals.py`): CloudTrail `LookupEvents` per removed service (`EventSource`), at most 50 pages, keeping AccessDenied events from the attached principals. `LookupEvents` covers management events only; data-plane denials aren't seen. Offline: `--rejects-file` with `{"denied": [{"principal", "action", "hour", "n"}]}`.

### 7.3 Read-only allowlist (NFR-2)
`aws/readonly.py` wraps boto3 clients and allows only listed operations. Anything else raises `MutatingCallBlocked`. The current allowlist:
`ec2:Describe*`, `logs:StartQuery`, `logs:GetQueryResults`, `logs:DescribeLogGroups`, `athena:StartQueryExecution`, `athena:GetQueryExecution`, `athena:GetQueryResults`, `s3:GetObject` (state bucket, Athena results, access logs), `s3:ListBucket`, `s3:ListAllMyBuckets`, `s3:GetBucketPolicyStatus`, `s3:GetBucketAcl`, `s3:GetBucketOwnershipControls`, `s3:GetBucketWebsite`, `s3:GetBucketLogging`, `cloudfront:ListDistributions`, `iam:Get*`, `iam:List*`, `iam:GenerateServiceLastAccessedDetails`, `iam:SimulatePrincipalPolicy`, `cloudtrail:LookupEvents`, `cloudtrail:StartQuery` and `cloudtrail:GetQueryResults` (opt-in Lake history, FR-16b; runs a query, changes no resource), `securityhub:GetFindings`, `securityhub:GetFindingsV2`, `securityhub:GetRemediationsV2`, `securityhub:ListExposuresByRemediationV2`, `cloudformation:DescribeStackResources`, `cloudformation:DescribeStacks`, `cloudformation:GetTemplate`, `s3:GetBucketPublicAccessBlock` (CloudFormation drift: the live bucket), `s3:GetAccountPublicAccessBlock` and `s3:GetBucketPolicy` (Pro live contract check, FR-53), `access-analyzer:Get*`, `access-analyzer:List*`, `sts:GetCallerIdentity`, `sts:AssumeRole`.
(Athena `StartQueryExecution` writes query results to the customer's results bucket. That's documented and is the only side effect.)

**Customer IAM policy** is generated by `posturanet init` from the same allowlist, so the two can't drift apart, with two differences that make it tighter than the allowlist:
- `sts:AssumeRole` is left out. PosturaNet uses it only to assume `aws.role_arn`, so it belongs to the identity that runs PosturaNet, scoped to that one role ARN. Granted on the read-only role with `Resource: "*"`, it would let the role chain into any role that trusts it.
- `s3:GetObject` and `s3:ListBucket` are a separate statement. `posturanet init --s3-bucket <name>` (repeatable: the Terraform state bucket, the Athena results bucket, S3 access-log buckets) limits them to those buckets; without it they cover every bucket and `init` prints a warning.

The in-process allowlist is a tripwire against PosturaNet's own bugs. The guarantee that nothing writes is the IAM policy on the role.

**Plan mode on pull requests.** `contract check` without `--plan` or `source-only` runs `terraform init` and `plan` on the PR's code with the role's credentials, and Terraform runs code during plan (providers, `external` data sources). Anyone who can push a branch can run code holding the role. Use `source-only: "true"` where untrusted people open branches, keep the role's object reads scoped with `--s3-bucket`, and limit the role's OIDC trust (for example to a GitHub environment with required reviewers).

**Opt-in change-set preview** ([design](design/cfn-changeset-preview.md)). Not part of the allowlist above. `aws/changeset.py` holds its own list (`cloudformation:CreateChangeSet`, `DescribeChangeSet`, `DeleteChangeSet`, `DescribeStacks`, `ListChangeSets`) and a `ChangeSetClient` with named methods only, built by `aws/session.py:changeset_client` under `cloudformation.changeset_preview.role_arn` and only when enabled. `posturanet init --changeset-preview` prints its separate policy: `CreateChangeSet` limited to change sets named `posturanet-*`, and an explicit Deny on `ExecuteChangeSet`, `CreateStack`, `UpdateStack`, `DeleteStack`, `RollbackStack`, `ContinueUpdateRollback`, `CancelUpdateStack` and `iam:PassRole`.

### 7.4 S3 public access (R2, FR-17, FR-50)
`s3fix/evidence.py`. Per bucket: `GetBucketPolicyStatus` (public policy), `GetBucketAcl` (AllUsers / AuthenticatedUsers grants), `GetBucketOwnershipControls` (ACLs disabled only with `BucketOwnerEnforced`), `GetBucketWebsite`. If the bucket is private and ACLs are disabled, Block Public Access changes no current access: confidence high, no logs needed. Otherwise `GetBucketLogging`, then `ListObjectsV2` + `GetObject` on the log target for the window (simple key format only; partitioned keys → stop and use an Athena export; past 20,000 objects only the newest are read and the window starts the day after the oldest one kept). Successful requests are classified: `-` anonymous, ARN account = bucket account → in-account, other account → cross-account, `svc:`/service → service, canonical ids → unknown. Anonymous use, cross-account use while the policy is public, a website on a public bucket, or a CloudFront origin without OAC/OAI on a public bucket each stop the fix. Unknown requesters go to `needs_review`. Requests that already failed (4xx/5xx) are ignored. Coverage is days with log objects over the window, which starts at the first log object. S3.1 lists every bucket (`ListBuckets`) and needs each private with ACLs disabled.

Offline export (`--evidence-file`): `{"account", "window": {"from", "to"}, "buckets": [{"name", "policy_public", "acl_public", "acls_enabled", "website", "logging", "missing_days"?, "requests": [{"requester", "operation", "status", "day", "n"}]}], "cloudfront": [{"id", "origin", "private"}]}`. Without `missing_days`, coverage counts only days with requests.

## 8. Synthesis

### 8.1 SG ingress (Z3)
- **Universe:** candidate rules = the observed source IPs/CIDRs × ports, plus aggregated supernets from /32 up to `max_prefix` (default /16 for private ranges, /24 for public), never exceeding the `must_deny` coverage.
- **Booleans:** `use_r` for each candidate.
- **Constraints:**
  - coverage: ∀ a ∈ must_allow: ∨ { use_r : covers(r, a) }
  - deny: ∀ d ∈ must_deny, ∀ r: use_r → ¬overlap_beyond_allowed(r, d)
  - quota: Σ use_r ≤ rules_quota − rules_not_in_scope
- **Objective (Optimize, lexicographic):** minimize total exposed addresses, then the number of rules.
- **Result:** the rule set → `hcl_render.py` rewrites only the target's `ingress` blocks; `rule_resources.py` rewrites only the open `aws_vpc_security_group_ingress_rule` and `aws_security_group_rule` resources (#115), keeping the repo's style (inline vs separate resources, descriptions). Values set by `var.x` or `local.x` are read by `locate/modules.py` `Values` (#116): one declaration, no override, `.tf.json` or `.tofu` file in the module, no tfvars file that sets it, and no module call outside the tree being read. A value set outside the repo (`TF_VAR_x`, `-var`) shows as a difference from the state and the plan's live rules, which stops the fix. Only the fix uses `Values`; the gate doesn't.
- **UNSAT** → StageStop ("observed traffic needs rules that would violate must_deny: …").

### 8.2 IAM least privilege (R3)
Minimal (action, resource-pattern) set covering the observed pairs, with wildcard limits (`max_wildcards`, never `*:*`). Verification replays every observed call through `SimulatePrincipalPolicy`. SCPs, resource policies and conditions that aren't modeled → `unknowns`.

### 8.3 LLM use (planned, not built)
No LLM is called today: explanations in the PR body come from templates. If one is added, it is allowed only for: (a) choosing between equivalent HCL styles when templates don't match the repo, and (b) writing the plain-English explanation in the PR body. The LLM output is schema-validated, the diff still goes through all validation, and the LLM never sees secrets (`llm/redact.py`) and never chooses rules.

## 9. Validation runner
Runs in a temp copy of the repo. Steps: write the diff → `terraform fmt -check` → `terraform init -backend=…` (read-only credentials) → `validate` → `plan -out` → `show -json` → plan-scope analysis → invariants (Z3 on the planned SG config) → finding re-check (the reused check logic on the planned attributes) → optional tflint/checkov → guardrails. Timeouts per step (default 300 s). A timeout means INCOMPLETE.

**Plan scope rule:** `resource_changes` must contain only the target address (or its rule child resources) with `actions` ⊆ {`update`} or, for separate rule resources, exactly the expected `create`, `update`, replace or `delete` of each rule resource, with the group itself unchanged. Drift is then checked against the group's live ingress in the plan, and the planned rules are read from the rule resources. Anything else → FAIL.

## 10. Delivery
- Branch: `posturanet/<fix_type>/<short-address>-<idempotency[:8]>`.
- Before creating anything, search open PRs for the label `posturanet` and body marker `<!-- posturanet:key=<idempotency> -->`. If one exists → update it, don't create a new one.
- PR body and check-run text follow [04_DESIGN_SYSTEM.md](04_DESIGN_SYSTEM.md) §6–7.
- Never merge, never approve, never push to the base branch.

## 11. Verification
Triggered by `posturanet verify <pr>` (scheduled workflow after apply) with the merge SHA and the expected attributes:
1. Read the live resource → do its attributes match the plan? If not → UNKNOWN ("not yet applied").
2. Re-run the finding check on live state → pass?
3. Watch window: flow-log REJECT from `must_allow` sources (SG), AccessDenied for the principal (IAM).
4. All good at the end of the window → CONFIRMED. Any regression → REGRESSED, open a revert PR (`git revert` of the merge SHA on a new branch), notify the owners.

**As built (R2).**
- *Verify spec.* Every fix PR body carries `<!-- posturanet:verify=<base64 JSON> -->` (`models/outcome.py: VerifySpec`): fix type, control, finding id, resource, address, idempotency key, watch window, and either the catalog changes (attribute fixes) or the rules after the fix plus the contract's `must_allow` (SG). `verify` needs nothing else, so no outcome files are committed to the repo. PRs without the marker stop.
- *Stages.* `pr` (merged? closed → REJECTED, open → OPENED) → `applied` (Terraform state at the address meets the spec; otherwise NOT APPLIED, exit 3) → `recheck` (the control on the applied state; Security Hub `GetFindings` when AWS is reachable: FAILED updated after apply → STILL FAILING, exit 4, no revert) → `watch` (SG only: Logs Insights inbound REJECTs to the group's ENIs matched against `must_allow`; any match → REGRESSED, exit 4) → `revert`.
- *Window.* Counted from the merge time, or `--applied-at` when the apply ran later. Before it ends with no regression → WATCHING (exit 0). No flow-log access → STOPPED/UNKNOWN (exit 3): a network fix is never confirmed without watching. Attribute fixes skip the watch (they remove no access) and are CONFIRMED from state. S3 fixes skip it too: the evidence already showed no public use, and denied anonymous requests afterwards can't be told apart from scanners.
- *Outcome share (FR-45a, opt-in).* `outcome_share.py: SharedOutcome` (pydantic, `extra="forbid"`, frozen) is the only thing that leaves: `{control, fix_type, outcome: held | reverted, evidence_days, agent_version}`. `record_for(run)` builds it from a verify `RunRecord`: CONFIRMED → `held`, REGRESSED/REVERTED → `reverted`, anything else → nothing. `control` must match `SERVICE.N` (`EC2.19`) and `fix_type` a known fix type, or nothing is sent. `evidence_days` is whole days of post-apply watching behind the verdict (`min(verify time, watch_until) − watch_from`), 0 for unwatched fixes. With `outcome_share.enabled`, the `verify` CLI POSTs it as JSON over HTTPS (`httpx`, 5 s timeout, no redirects) after the run; any failure is one stderr warning and the exit code is unchanged. Not an AWS call, so the read-only allowlist is untouched. `posturanet outcomes preview <run.json>...` prints the same records from saved `verify --format json` output and sends nothing. Re-running verify on a confirmed PR sends the record again; there is no client-side de-duplication (the record carries no id to de-duplicate on). The receiver is `receiver/api/outcomes.py` (a Vercel Python function at `https://outcomes.posturanet.com/api/outcomes`), which keeps counters only; the client still ships no default endpoint.
- *Revert.* Restores each file the PR changed to its content at the merge commit's first parent, deletes files the PR added, on `posturanet/revert/<key8>`, labels `posturanet, regression, risk:high`. If any file changed on the base since the merge → stop (`git revert -m 1` by hand). Not counted against `max_open_prs`. Only with `--open-pr`.

## 12. Interfaces (contracts)

### CLI
```
posturanet init [--changeset-preview]                 # read-only policy; or the opt-in preview role's policy
posturanet findings list <file.json>... [--all] [--format text|json]   # one or more scanner files; each issue once
posturanet findings split <file.json>... [--out findings/]            # one file per fixable issue
posturanet fix <finding-id|resource-id|finding.json> [--dry-run | --open-pr] [--evidence-file flows.json] [--window 90d] [--format text|json]
posturanet contract build <resource> [--evidence-file flows.json] [--window 90d] [--dry-run]
posturanet contract check --plan tfplan.json          # exit 5 on BLOCK, 3 on UNKNOWN
posturanet contract check --source [--file x.tf]      # offline, from HCL; same exit codes
           [--github-check --sha <commit>]            # publish a "PosturaNet contract" check run
posturanet hook claude-code                           # Claude Code hook (stdin event): PostToolUse on edits, PreToolUse on Bash and on edits to contracts/config
posturanet agent fix --log <flight.jsonl> --policy <file> [--mcp-config .mcp.json] [--approve-writes] [--pubkey k.pub] [--write] [--open-pr]
posturanet agent verify --log <new.jsonl> --policy <file> [--pubkey k.pub] [--open-pr]   # exit 5 when the fix refused a call, 3 on UNKNOWN
posturanet mcp                                        # read-only MCP server (stdio)
posturanet verify <pr-url|owner/repo#n|n> [--open-pr] [--state s.json] [--rejects-file r.json] [--applied-at ISO] [--window 72h] [--offline]
posturanet outcomes preview <run.json>...              # what the opt-in outcome share would send; sends nothing
posturanet evidence keygen <key-id>                             # pro
posturanet evidence record <run.json>...                       # pro
posturanet evidence export --period 2026Q4 --framework soc2     # pro
posturanet evidence verify                                      # free; exit 4 when anything doesn't verify
posturanet license status
posturanet schema export
```
**Exit codes:** `0` success (including report-only) · `2` usage/config error · `3` stopped (UNKNOWN / fail-closed, no PR) · `4` validation FAIL · `5` gate BLOCK · `6` license required for the requested feature · `10` internal error.

### MCP tools
| Tool | Input | Output | Side effects |
|---|---|---|---|
| `explain_finding` | finding id / resource | Location + evidence summary | none |
| `propose_fix` | finding id / resource | Diff + SafetyContract + ValidationReport | none |
| `check_change` | plan JSON, or nothing + optional `files` (source mode) | PASS / BLOCK / UNKNOWN + reasons, contract lines; `network`, `s3_public` and `iam` contracts (`gate.py`, `s3fix/gate.py`, `iamfix/gate.py`); also the destructive-change rules (FR-55, `destructive.py`) and the exposure rules (FR-61, `exposure.py`), from the plan or from the working tree against the last commit (`source_diff.py`) | none |
| `open_fix_pr` | proposal id | PR URL | **write. Requires confirmation.** |

### GitHub Action inputs
`command` (fix | verify | gate), `target`, `license`, `config` (path), `model` (none | bedrock | …), `dry-run`.
R1 ships `command: fix | contract-check`, `target`, `open-pr`, `dry-run`, `evidence-file`, `working-directory`, `version`; outputs `result` and `pr-url`.
R1.5 adds `command: check` (runs `terraform plan -lock=false` itself, or takes `plan`), `source-only`, `fail-on-unknown`, `check-run`, `github-token`; output `check-url`.
0.3.1 adds `comment` (default on): one sticky PR comment, marked `<!-- posturanet:contract-check -->`, posted on BLOCK or UNKNOWN and edited on later runs; a PASS never posts a new one. A refused comment (fork PR, no `pull-requests: write`) is a warning and never changes the result. Output `comment-url`. CLI: `contract check --github-comment <PR>`. The Action's metadata is also at the repo root (`action.yml`, `uses: Mihirajmera/posturanet@<tag>`) so it can be listed on GitHub Marketplace; `action/action.yml` stays for existing workflows.

### Plugins (Pro)
`posturanet` (the console script) loads every `posturanet.plugins` entry point before parsing arguments and calls it with `{"root": app, "contract": contract_app}` (the Typer apps); a plugin adds its own commands. A plugin that fails to load prints one warning and every free command keeps working (FR-43). The core has no license code: `posturanet-pro` checks its own key (FR-42..44). Living contracts (R11, FR-52..54: `contract refresh`, `contract live`) live there; the core keeps the shared pieces they use: `GateResult(mode="live")` with `ContractResult.live`, its rendering, `GitHub.upsert_issue`, and `S3Use.reason`.

## 13. Reuse from `postura-backend`
| Source | Target | Change |
|---|---|---|
| `app/aws/discovery/checks*.py`, `registry.py`, `runner.py` | `validate/recheck.py` | Extract pure check functions to run against attribute dicts (planned or live) |
| `app/aws/remediation/ip_safe.py`, `fix_builders.py`, `fix_catalog.py`, `typed_actions.py` | `synth/` | Keep sensitive-port lists and safe-CIDR logic. Output HCL, not API calls. |
| `app/aws/safety/engine.py`, `safety_catalog*.py` | `models/safety_contract.py`, `contracts/invariants.yaml` | Map risk and disruption classes |
| `app/services/formal_verification.py` | `synth/sg_z3.py`, `validate/invariants.py` | Extend from checking to synthesis |
| `app/services/iac_service.py` | `synth/hcl_render.py`, `templates/` | Reuse HCL templates |
| `app/services/rollback_service.py` | `verify/revert.py` | Revert PR instead of API rollback |
| Founder repos `aws-compliance-as-code`, `agent-flight-recorder` | `posturanet-pro/evidence_pack/` | OSCAL mapping, hash chain, signing |

Copy code in. **Don't import from `postura-backend`.** Keep a header comment `# Adapted from postura-backend/<path>` on adapted files.

## 14. Adding a new fix type (checklist)
1. Add the control mapping in `ingest/controls.json`.
2. Add a collector in `evidence/` with confidence rules.
3. Add a contract kind and default invariants.
4. Add synthesis in `synth/` and a template.
5. Add a re-check function in `validate/recheck.py`.
6. Add fixtures plus unit, property and benchmark cases. The wrongly-reported-safe count must stay 0.
7. Update the PRD (FRs) and this doc.

### 14.1 Adding an attribute fix (catalog row)
1. Add a row to `src/posturanet/configfix/catalog.json`: `control`, `title`, `resource_type`, `changes`, optional `when`, `scope`, `why`, `note`, `risk`.
2. Only settings that remove no access or traffic. Cost or client impact goes in `note`; anything reviewers must check sets `risk: medium` (adds `needs-review`).
3. `pytest tests/unit/test_configfix.py tests/integration/test_configfix_fmt.py` runs a round trip, an in-place replace and a real `terraform fmt -check` for every row.
4. `posturanet fixes show <control>` must read correctly. Add a CHANGELOG line.
5. CloudFormation (optional): `cfn_type` on the row and `cfn` on every change and `when` condition, a property path under `Properties` (`versioning_configuration.status` → `VersioningConfiguration.Status`). `cfn_value` gives the CloudFormation value when it differs (ECS `AssignPublicIp: DISABLED` for `assign_public_ip = false`). A path ending in `List[key]` is the `Value` of the `{Key, Value}` item with that `Key` (`LoadBalancerAttributes[deletion_protection.enabled]`); the item, or the list, is added when missing, and the value is written as a string. A row missing any of them or a property that is a list of other objects (`OwnershipControls.Rules`, `MethodSettings`, `Logging.ClusterLogging.EnabledTypes`) stays unmapped, and account-scope rows are never mapped; on a template those stop with UNKNOWN. `test_cfn_attrs.py` checks every mapped row.

### 14.2 S3 public access (as built, R2)
- *Fix.* `s3fix/__init__.py`. Bucket controls find the `aws_s3_bucket_public_access_block` whose state `bucket` is the finding's bucket and set the four flags in place (reusing the attribute editor). With none in state, it stops if the code already declares one (not applied yet), otherwise it inserts a new block after the bucket's block, `bucket = aws_s3_bucket.<name>.id`, fmt-aligned. S3.1 does the same for `aws_s3_account_public_access_block`, or adds `s3_account_public_access_block.tf` at the Terraform root. `count`/`for_each` buckets stop.
- *Contract.* Kind `s3_public` (`models/s3.py`, `s3fix/contract.py`), at `<contracts.dir>/<block address>.yaml`: `exposure` per bucket, `must_keep` (requesters that keep access), `must_block` (anonymous, cross-account via public policy), `needs_review`. Written before an evidence stop, so the owners can review it. Approved contracts are never overwritten; reviewed requesters in `must_keep` stop being blockers. Anonymous and cross-account-via-public-policy use can't be approved away.
- *Validation.* The attribute-fix gates with `create`: `plan_scope` must see exactly one `create` of the new address (or one in-place update), `recheck` reads the four flags in the edited code, `plan_matches` reads them in the planned `after`.
- *PR.* Branch `posturanet/s3/<control>-<bucket>-<key8>`; the body adds an Evidence section; the contract file is in the PR. Risk low when nothing is public today, medium when the logs were needed. Verify spec `fix_type: s3_public`, `watch_hours: 0`.

### 14.3 IAM least privilege (as built, R2)
- *Fix.* `iamfix/`. Only customer-managed `aws_iam_policy`. `doc.py` reads the `policy` value as `jsonencode({...})`, a heredoc JSON or `data.aws_iam_policy_document.<x>.json` (its `statement` blocks), with spans; anything else stops. `shrink.py` replaces each targeted wildcard (IAM.1: `"*"`; IAM.21: `service:*`) with the used actions it covered, keeps every other action, and never touches resources, conditions or Deny statements. Short lists stay on one line; more than 3 actions go one per line, and `=` is realigned the way `terraform fmt` does. CRLF files are kept CRLF.
- *Contract.* Kind `iam` (`models/iam.py`, `iamfix/contract.py`) at `<contracts.dir>/aws_iam_policy.<name>.yaml`: `must_allow` (evidence and human), `must_remove`, `reviewed_services`, `needs_review`. Written before an evidence stop; approved contracts are never overwritten.
- *Validation.* guardrails, `recheck` of the edited code, `invariants` (allows nothing new; every used action still allowed; `model_scope`: action names and wildcards only), fmt, validate, `plan_scope` (one in-place update), `plan_matches` (planned policy JSON passes the control and allows exactly the edited actions; nothing else on the policy changes).
- *PR.* Branch `posturanet/iam/<control>-<name>-<key8>`, label `needs-review` when humans reviewed data-plane services. Verify spec `fix_type: iam_least_privilege`, `watch_hours: 72`, `actions_removed`, `actions_after`, `principals`. Applied = no removed wildcard in the state policy and every kept action present; a denial of a removed, not-kept action is a regression.

### 14.4 CloudFormation and SAM (FR-10a)
`cfn/`. Same evidence, contracts, Z3 synthesis, gates and PR bodies as Terraform; only locate, edit and validate differ. `pipeline.py` picks it with `cfn.is_cloudformation` (config `iac`, or auto).
- *Templates.* `template.py` composes YAML or JSON with ruamel (no construction), so every node keeps exact start and end offsets; block collections end at their last child, so trailing comments stay outside a span. Short forms read as long forms (`!Ref X` → `{"Ref": "X"}`, `!GetAtt A.B` → `{"Fn::GetAtt": ["A", "B"]}`). Found by scanning the repo for files whose `Resources` hold `AWS::` types (skips `.git`, `node_modules`, `cdk.out`, `.aws-sam`).
- *Locate.* `locate.py`. Physical id (SG id, bucket name, policy ARN) → `DescribeStackResources(PhysicalResourceId=…)` or the export → stack + logical id + type → the one template defining it (`cloudformation.templates` breaks ties). Address `cfn.<stack>.<LogicalId>` (contract file `cfn.<stack>.<LogicalId>.yaml`, idempotency issue `control@address`). Not in a stack, not in any template (SAM-generated), or ambiguous → StageStop UNKNOWN.
- *Edit.* `edit.py` splices text; nothing outside the replaced span changes. SG: each `SecurityGroupIngress` entry holds one CIDR, so open entries are removed and the synthesized rules go where the first one was, as block YAML, one-line flow (`- {…}`) or JSON to match. Standalone `AWS::EC2::SecurityGroupIngress` resources whose `GroupId` is `!Ref <group>` or `!GetAtt <group>.GroupId` (short or long form) join the inline rules: an open one is deleted as a whole block (comments around it kept, no doubled blank line), or, when it is the first open entry, edited in place to carry the first new rule, with renamed copies (`<Id>2`, …) in the same style for the rest. A `SecurityGroupIngress` whose `GroupId` can't be tied to a resource in the template (parameter, `!ImportValue`, literal id, other attribute), or an intrinsic in a rule field that `Scope` can't resolve, stops UNKNOWN. `template_scope` and `drift` treat the group plus its standalone ingress resources as the target; the gate reads them through the same `parse_sg`. S3: the four `PublicAccessBlockConfiguration` flags on the `AWS::S3::Bucket` (false → true in place, missing ones appended, the whole block added if absent). IAM: `Action` lists in one policy document (see *IAM documents*), same `shrink.py` result as Terraform. Attribute fixes: `ConfigFix.for_cfn()` turns a mapped catalog row (§14.1) into CloudFormation types and paths; `attr_edit` checks `when`, then per change replaces the scalar in place (`"false"` → `true`), appends to an `includes` list, or inserts the missing key and any missing parents with `insert_pairs`, re-parsing between changes so two changes can share a new parent. Strings `"true"`/`"7"` read as their bool/number; an intrinsic on the target or any parent stops. CRLF is kept.
- *Validation.* `validate.py`, all static: guardrails; `template_scope` (the edited template parses, the Type is unchanged and nothing but the target differs); per type `template_matches` + `invariants` + `recheck` (SG), `recheck` (S3), `recheck` + `invariants` (IAM), `recheck` (attribute fixes: every change met) on the re-parsed edited resource; `drift` (required) compares the target with `GetTemplate(TemplateStage=Original)` and, for a security group, the live group's ingress (inline and standalone `SecurityGroupIngress` rules alike, via `parse_sg`: CIDRs, and `SourceSecurityGroupId` / `SourcePrefixListId` sources against the live `UserIdGroupPairs` / `PrefixListIds`, a `!Ref` or `!GetAtt .GroupId`/`.PrefixListId` to a resource in the stack resolved to its physical id with `DescribeStackResources`; a source that can't be resolved (a parameter, `!ImportValue`, a `SourceSecurityGroupName`) drops the source comparison, CIDRs are still compared, and the check detail names it) (`DescribeStackResources(LogicalResourceId=…)` → `ec2:DescribeSecurityGroups`, already covered by `ec2:Describe*`) with the template's rules before the edit, so a group changed outside CloudFormation fails it; for a bucket, the live Block Public Access flags (`s3:GetBucketPublicAccessBlock`; no configuration = all off) against the template's; for a managed policy, the live default version's actions (`iam:GetPolicy` → `iam:GetPolicyVersion`, covered by `iam:Get*`; URL-encoded documents are decoded) against the template's, per statement as (Effect, Action, NotAction), case-insensitive and unordered (resources and conditions aren't compared: templates build them with intrinsics, and the fix only edits actions); inline policies aren't read live; ports are ignored for protocol `-1` and CIDRs are canonicalised on both sides; a failed read is ERROR; skipped in a dry run; `changeset` is SKIPPED and not required unless `cloudformation.changeset_preview` is on (creating one needs `cloudformation:CreateChangeSet`). Opted in and outside a dry run, it is required: `DescribeStacks` (a busy stack → ERROR), a sweep of `posturanet-*` change sets older than an hour, an UPDATE change set of the edited template (`posturanet-<diff sha[:12]>`, previous parameter values, only the capabilities the stack already has), then PASS only for one `Modify` of the target with `Replacement: False` (for a security group, its own `SecurityGroupIngress` resources (`GroupId` a `!Ref`/`!GetAtt .GroupId` to it, before or after the edit) may be added, modified, replaced or removed; CloudFormation replaces one to change its rule, and the target itself may then be absent from the change set); replacement of the target, other resources, an empty or rejected change set → FAIL; throttling, timeout, access denied → ERROR. The change set is deleted in a `finally`, and a failed delete turns the check into ERROR. Templates over 51,200 bytes stay SKIPPED (they'd need an S3 upload); `cfn-lint` runs when installed (optional).
- *IAM documents.* `edit.select_policy`. A finding on an `AWS::IAM::ManagedPolicy` edits its `PolicyDocument`. A finding on an `AWS::IAM::Role`/`User`/`Group` (located by name: an IAM principal's physical id is its name, so the ARN's last segment is matched too) gathers its inline `Policies` entries and every `AWS::IAM::Policy` in the template that `Ref`s it; a SAM role (`<Function>Role`, no source line) maps to the `AWS::Serverless::Function` whose `Policies` statement documents SAM turns into `<Function>RolePolicy<n>`. Exactly one document with the control's wildcard is edited; zero or several, a SAM policy template or managed name only, an `AWS::IAM::Policy` that also attaches elsewhere, a function with its own `Role`, or an intrinsic in `Action`/`Resource` → UNKNOWN. Address `cfn.<stack>.<LogicalId>.<PolicyName>` for inline documents (logical ids have no dots, so the gate splits on the first one). Evidence is the principal's last-accessed report (role/user/group ARN), which spans all its policies, so it errs toward keeping actions.
- *Gate.* `contract check --source` routes `cfn.` contracts to the template: SG rules, IAM `PolicyDocument` (UNKNOWN on intrinsics) and the bucket's flags plus `AWS::S3::BucketPolicy` resources in the same template.
- *Contract build, verify, hook, MCP.* `contract build --all` lists the security groups, buckets and managed policies in the stack-resources export (`--state` or `cloudformation.stack_resources`; required) that a template here defines, and builds each like `posturanet fix <id>` with `stop_after=contract` (targets `sg-…`, `S3.8:<bucket>`, `IAM.21:<arn>`, as for Terraform: a contract is per resource). `verify` on a `cfn.` address reads the stack's template (`GetTemplate(TemplateStage=Original)`, or offline `--state` holding `get-template` output or the template) instead of Terraform state, maps the resource to Terraform attribute names (`ingress`, `policy`, the four Block Public Access flags) and runs the same applied / re-check / watch stages; no template source, an unparsable template or a non-literal value → UNKNOWN. The Claude Code hook and MCP `check_change(files=…)` take `.yaml/.yml/.json/.template` files that look like templates (`AWS::` and `Resources`) as well as `.tf`; other YAML and JSON match no contract and pass untouched. An edited template that no longer parses is UNKNOWN, never a silent PASS.
- *Scanner findings.* Checkov `cloudformation` reports (`resource: AWS::EC2::SecurityGroup.BastionSG`, `repo_file_path`) and Trivy `Type: cloudformation` results (`CauseMetadata.Resource` is the logical id) ingest as `cfn-template:<path>#<LogicalId>` (`ingest/iac.py`). `locate.resolve_template_ref` reverse-maps the path through `cloudformation.templates` (exactly one stack, else UNKNOWN), checks the template defines that logical id (and type, when Checkov gives one), and reads the physical id from the export or `DescribeStackResources(StackName=…, LogicalResourceId=…)`; then locate runs as for any finding. Only SG ingress, S3 Block Public Access and IAM least privilege apply: catalog rows name Terraform types, so attribute checks on templates stay unsupported.
- *Parameters, conditions, nested stacks.* `params.py` `Scope` reads `!Ref <Param>` from the deployed stack (`DescribeStacks` → `Parameters`, `ResolvedValue` for SSM types) or, offline, the parameter `Default` plus what a parent passes. NoEcho parameters are never read; pseudo parameters, `!Sub`, `!GetAtt` and the like stay unresolved. Conditions (`Fn::Equals`/`And`/`Or`/`Not`/`Condition`) evaluate only when every input is known. Rule, flag and `Action` fields resolve through `Scope`; a value that resolves is read for the contract and re-check, and an `Fn::If` list item that resolves to `AWS::NoValue` is kept as written. An edit never rewrites a parameter- or condition-sourced value: if the fix needs one changed, it stops UNKNOWN naming the parameter or condition. A resource whose `Condition` is unknown or false → UNKNOWN. A stack-resources row in a nested stack (its stack id is the physical id of an `AWS::CloudFormation::Stack` row, from the export or `DescribeStackResources`) resolves its parent first, then follows the parent's `TemplateURL` (or SAM `Location`) as a path relative to the parent template, inside the repo; URLs, Serverless Application Repository apps, paths outside the repo and chains deeper than 5 → UNKNOWN. `cloudformation.templates.<nested stack name>` overrides the walk.
- *Not yet.* Unmapped attribute-fix rows, `posturanet verify` of a CloudFormation attribute fix, S3.1, live-resource drift for S3 (`s3:GetBucketPublicAccessBlock` isn't allowlisted) and IAM, security-group sources other than CIDRs in the live comparison. `contract check --source` doesn't read parameter values (no stack context), so parameterised fields there stay UNKNOWN.

### 14.5 AWS CDK (FR-10b)
`cdk/`. CDK synthesizes to CloudFormation, so the stack mapping, the template checks (`cfn.validate.sg_checks` / `s3_checks` / `iam_checks`, `drift`) and the gates are CloudFormation's; only locate, edit and the synth step are new. `pipeline.py` picks it with `cdk.is_cdk` before `cfn.is_cloudformation` and runs the same `_run_sg` / `_run_s3` / `_run_iam` with `iac="cdk"`.
- *Assembly.* `app.py`. `cdk.assembly` (a `cdk.out` CI synthesized from this commit), else `cdk synth --no-lookups --no-notices --quiet --output <temp>` in `cdk.app` (or the one `cdk.json` in the repo). The CLI runs with every AWS credential variable removed, `AWS_SHARED_CREDENTIALS_FILE` / `AWS_CONFIG_FILE` pointed at a missing file and `AWS_EC2_METADATA_DISABLED=true`, so it makes no AWS calls (region variables stay, so templates that read the region match). It does run the customer's app, as their own CI does. A dry run never synthesizes: without `cdk.assembly` it stops at locate. `manifest.json` artifacts give each stack's deployed name (`stackName`, else the artifact id) and template; nested `cdk:cloud-assembly` artifacts (Stages) are followed.
- *Locate.* Physical id → stack + logical id (`cfn.locate.stack_row`) → the resource in the synthesized template → `Metadata.aws:cdk:path`. A path ending in `/Resource` is an L2 construct's default child; its parent segment is the construct id. `source.py` masks comments and string contents (offsets kept), then finds the one `new …SecurityGroup(` / `…Bucket(` / `…ManagedPolicy(` call (TS) or call without `new` (Python) whose second argument is that id as a plain string literal, in `*.ts` / `*.py` under the app (skips `node_modules`, `cdk.out`, virtualenvs, tests, `*.d.ts`). None, several, an L1 path or no metadata → StageStop UNKNOWN. Address `cdk.<stack>.<LogicalId>`; location is the construct's file and line.
- *Edit.* Literal shapes only; anything else is UNKNOWN. SG: in the group's file, `addIngressRule` / `connections.allowFrom` / `connections.allowFromAnyIpv4` calls (and snake_case) on the variable the construct is assigned to (assigned once in the file), with `Peer.anyIpv4|anyIpv6|ipv4('…')|ipv6('…')` and `Port.tcp|udp|tcpRange|udpRange|allTcp|allUdp|allTraffic(…)` or `Port.SSH|HTTP|HTTPS|RDP`; group peers (`addIngressRule(otherSg, …)`, `connections.allowFrom(otherSg, …)`, `otherSg.connections.allowTo(sg, …)`); and `CfnSecurityGroupIngress` whose `groupId` is `<var>.securityGroupId` / `attrGroupId` with every prop a literal. `cdk/validate.trace_sg` checks they explain the template exactly: inline CIDR rules = the calls; each standalone ingress with a CIDR = the `CfnSecurityGroupIngress` its `aws:cdk:path` names; each standalone ingress with `SourceSecurityGroupId` under the group's path = a peer call with the same ports (multiset); anything else stops. Open calls and open `CfnSecurityGroupIngress` statements (a statement of its own, value unused) are removed, and one `addIngressRule` per synthesized rule goes where the first was, in its indent, quotes and `;`. Peer calls are never edited. `template_scope` allows the removed `CfnSecurityGroupIngress` resource to disappear; the group's other ingress resources must not change. S3: `blockPublicAccess` / `block_public_access` set to `BlockPublicAccess.BLOCK_ALL` (replacing a `BlockPublicAccess.X` or `new BlockPublicAccess({…})` literal, or added to the props object or keyword arguments in their layout; no import is added). IAM: the `actions` array of each `PolicyStatement` written inside the `ManagedPolicy` call, after checking they map one-for-one (same count, same action sets) to the synthesized statements, so `addStatements` or policy minimization stop. CRLF is kept.
- *Validation.* `validate.py`: guardrails; `source` (required: the edited file re-read gives exactly the synthesized rules, `BLOCK_ALL`, or the kept actions); `cdk_synth` (required; SKIPPED in a dry run, so a dry run is INCOMPLETE): the edited file is written in place for the synth and always restored, then `template_scope` (only the target changes; `AWS::CDK::Metadata` ignored) and the CloudFormation per-type checks run on the newly synthesized resource; `drift` as §14.4 on the synthesized-before resource; `cdk_diff` always SKIPPED and not required (it needs the CDK CLI's own credentials and bootstrap roles).
- *Gate.* `contract check --source` routes `cdk.` contracts to the synthesized template (synthesized once per run) and reports the construct's file and line; a failed synth is UNKNOWN.
- *Attribute fixes.* `cdk.attr_diff` adds `(var.node.defaultChild as <mod>.Cfn<Type>).addPropertyOverride('<Path>', <literal>)` (Python: `var.node.default_child.add_property_override(...)`) after the construct's statement, for any L2 class; `cdk.validate_attr` checks the overrides are in the source and re-runs the catalog check (`cfn.validate.attr_checks`) on the synthesized template. Scanner template refs resolve through `cdk.resolve_template_ref` (assembly manifest → stack → `cfn.locate.deployed_id`).
- *L1 constructs.* A path ending in the construct id (no `/Resource`) resolves to the `Cfn<Type>` class; the stack's template must have only one resource of that type with that id. `source.sg_source` / `blocks_all` / `statements` read the literal props (TS objects, Python dicts or `…Property(k=v)` calls); renderers edit them in place, and attribute fixes override on the construct itself.
- *Not yet.* Other CDK languages (Java, C#, Go; why: PRD FR-10b), constructs whose id is computed or repeated, ingress added from other files or with computed values, `iam.Policy` / `addToPolicy`, attribute checks from IaC scanners on templates (ingest maps scanner checks to attribute controls for Terraform types only).

### 14.6 Pulumi (FR-10c)
`pulumi/`. Pulumi state is not CloudFormation, so the program's literals are turned into a one-resource CloudFormation template (`model.resource`) and the CloudFormation checks (`cfn.validate.sg_checks` / `s3_checks` / `iam_checks`, `cfn.parse_sg` / `parse_policy` / `s3_flags`) run on it unchanged. `pipeline.py` picks it with `pulumi.is_pulumi` (after `cdk.is_cdk`) and runs `_run_sg` / `_run_s3` / `_run_iam` with `iac="pulumi"`.
- *Export.* `stack.py`. `pulumi.stack_export` (else `--state`) is read as `deployment.resources`; each row's URN gives stack, qualified type and name. Rows marked `delete` or `pendingReplacement` are skipped; secret values (Pulumi's secret signature) read as COMPUTED and are never logged. Nothing runs the Pulumi CLI.
- *Locate.* Physical id or `outputs.arn` → the one row of the wanted type (S3: the `BucketPublicAccessBlock` whose `bucket` is the finding's bucket; none → UNKNOWN, PosturaNet won't add a resource). A qualified type with `$` or a parent other than the stack is a resource inside a component (`component.py`): the parent must be the export's only row of its type and sit directly under the stack (one `$` in the type chain; nested components → UNKNOWN); exactly one TypeScript class extending `ComponentResource` with `super("<type>", …)`, Python class with a `ComponentResource` base and `super().__init__("<type>", …)`, or Go function calling `ctx.RegisterComponentResource("<type>", …)` must register it; the program must instantiate it once (`new Name(` / `Name(`, definitions and comments excluded); and inside its body the call is the one named by the URN's name literal, or else the only call of the class when its name is computed. Any failure → UNKNOWN with the reason. YAML programs can't define components, so a YAML resource in one stops. The source is `Pulumi.yaml`'s directory (`pulumi.program`, or the one in the repo) plus `main:`; runtime `nodejs` reads `*.ts`, `python` reads `*.py` (CDK's `source_files` skips). `source.find` reuses CDK's masking and finds `new <…module.>Class(` (TS) or `<…module.>Class(` (Python) whose first argument is the name literal; a bare `Class(` is not trusted to be AWS. For a group, the export's ingress rule resources with `securityGroupId` equal to its id are parts of the target too; every rule call in the program must be in the export and point at `<groupVar>.id` exactly when the export says it belongs (else UNKNOWN). `model.explains` then requires the literals to give exactly the export's inputs, and `model.drift` the inputs to equal the outputs (a group's outputs may list its rule resources or not, depending on refresh). Address `pulumi.<stack>.<name>`.
- *Literals.* `source.parse`: string, integer and boolean literals, arrays, TS object literals, Python dicts and `…Args(…)` calls, and `JSON.stringify` / `json.dumps` of an object; everything else (variables, spreads, shorthand, template strings, `pulumi.Config` calls) is COMPUTED, which never compares equal. Python snake_case names read as camelCase. Go programs (`runtime: go`; `*.go` under `main:`, without `_test.go` and `vendor/`) use the same scanner (`cdk.source.mask` with Go comments, interpreted and raw strings) and `source.parse_go`: the call is `<module>.New<Class>(ctx, "name", &<module>.<Class>Args{…})`; `pulumi.String/Int/Bool` (and `…Ptr`) of a literal, `…Array{…}`, `&…Args{Field: …}` (PascalCase fields read as camelCase) and `pulumi.String(`…`)` of a raw string holding a JSON object (masked as JSON and read with the TypeScript rules) are literals; everything else is COMPUTED. A Go rule's group reference must be `<group var>.ID()`. C# programs (`runtime: dotnet`; `*.cs` under `main:`, without `bin/` and `obj/`) use the same scanner (`cdk.source.mask` with C# comments, chars, verbatim `@"…"` and raw `"""…"""` strings, and the commas of generic type arguments blanked) and `source.parse_cs`: the call is `new <…>SecurityGroup("name", <args>)`, either qualified by its module (`Aws.Ec2.`) or bare in a file with `using Pulumi.Aws.Ec2;` (`source.trusted`); plain `"…"` strings, integers, `true` / `false`, array, `InputList` and `List` collection initializers, `new() { Key = … }` / `new …Args { … }` object initializers (PascalCase keys read as camelCase, `PolicyDocument` as `policy`), `new Dictionary<…> { ["Key"] = … }` and `JsonSerializer.Serialize` of a dictionary are literals; everything else (interpolated and verbatim strings, variables, config, `new { … }`) is COMPUTED. A C# rule's group reference must be `<group var>.Id`. Components: a class `: ComponentResource` whose constructor calls `: base("<type>", …)`. Java programs (`runtime: java`; `*.java` under `main:`, without `build/`, `target/` and `test/` directories) use the same scanner (Java comments, chars, strings and text blocks, and generic commas blanked) and `source.parse_java`: the call is `new <…>SecurityGroup("name", <args>)`, qualified (`com.pulumi.aws.ec2.`) or bare in a file that imports the class or `com.pulumi.aws.ec2.*`; plain `"…"` strings, integers, `true` / `false`, `List.of` / `Arrays.asList`, `Map.of` with string keys, `<…>Args.builder()` chains of `.key(…)` setters ending in `.build()` (each setter once; a list setter such as `ingress` or `cidrBlocks` reads its varargs as the list), and `serializeJson(jsonObject(jsonProperty("Key", …), …))` with `jsonArray(…)` are literals; everything else (concatenation, variables, config, `toBuilder()`) is COMPUTED. A Java list's span is the inside of its parentheses, so a new list is written as its items. A Java rule's group reference must be `<group var>.id()`. Components: a class `extends ComponentResource` that calls `super("<type>", …)`. YAML programs (`runtime: yaml`; resources in `Pulumi.yaml`, or `Main.yaml` under `main:`) are read by `yaml_source.py` from ruamel.yaml's parse events, which carry each value's exact character span, into the same `Lit` shapes: strings, integers, booleans (YAML 1.2), lists and maps, and `fn::toJSON` of a literal map; `${…}` interpolations, other `fn::` calls, anchors, aliases, tags, merge keys, null, floats and dates are COMPUTED. A resource is its key in `resources:` (or a literal `name:`) with a literal `type` in either token form (`aws:ec2:SecurityGroup`, `aws:ec2/securityGroup:SecurityGroup`); a `get:` resource is computed; a standalone rule's group reference must be `${<group key>.id}`.
- *Edit.* `validate.py`. SG: each open entry is replaced by its kept CIDRs plus the synthesized rules it covers, one entry per rule in the entry's own shape (TS object, dict, or `…IngressArgs(` call; same quotes; one per line when the list is multi-line); an emptied list is `[]`. A `SecurityGroupRule` gets its `cidrBlocks` / `ipv6CidrBlocks` narrowed when every rule keeps its ports; a `vpc.SecurityGroupIngressRule` its single `cidrIpv4` when one rule replaces one; otherwise UNKNOWN. S3: `false` flags become `true`, missing ones are appended in the call's layout. IAM: each changed statement's `Action` array (or string) is rewritten in place, in the CDK array layout. CRLF is kept; one diff may span several files (rule resources elsewhere). Go edits write `pulumi.String/Int/Bool(…)` values and new ingress entries in the struct type the entry uses (an emptied list is `<Type>Array{}`); new struct fields are not gofmt-aligned. C# edits write plain literals and `new[] { … }` string arrays; a new ingress entry is `<the entry's own new …Args> { Key = … }`; missing flags are added to the object initializer; an `Action` array keeps its braces and layout; a fix that would empty an inferred `new[] { … }` (no element type) stops for a hand edit. Java edits replace the items inside a list's parentheses (an emptied varargs list is `.ingress()`); a new ingress entry is `<the entry's Args type>.builder().key(…)….build()`; missing flags are new setters right before `.build()`, on their own line when the setters are; a single-string `Action` that becomes several is `jsonArray(…)`. YAML edits replace only the spans of the values that change, so comments, key order, quotes and indentation stay: a new ingress item is a copy of the item it replaces with its values swapped (a missing `description` stays missing; an item without the needed key is UNKNOWN), block lists stay block (`- ` items at the same column) and flow lists stay flow, missing flags are added as keys at the properties' indentation, and plain scalars stay plain only when they read back as the same string.
- *Validation.* guardrails; `source` (the edited files re-read give exactly the synthesized rules, four `true` flags, or the kept actions); `program_scope` (each edited file is byte-identical outside the parts' constructor calls, which still resolve by name); the CloudFormation per-type checks on the edited literals; `drift` (required, offline: export inputs vs outputs; no refresh is run); `pulumi_preview` always SKIPPED and not required. Every check runs in a dry run too, since none needs AWS.
- *Gate.* `contract check --source` routes `pulumi.` contracts through the export to the program and judges the working tree's literals; the export is read once per run. An unresolvable target is UNKNOWN when any program file is in the checked set. S3 contracts report UNKNOWN when the program has an `aws.s3.BucketPolicy` (not judged yet).
- *Not yet.* Java policies built other than with `serializeJson(jsonObject(…))`, C# policies built other than with `JsonSerializer.Serialize` of a literal dictionary, Go policies built with `json.Marshal`, the AWS Native provider, nested components and components instantiated more than once (an edit would change every instance), `pulumi preview` (needs a read-only credential story for the backend and provider), bucket policies in the gate, attribute fixes and IaC scanner findings on Pulumi programs.

### 14.7 AI agent least privilege (as built, FR-62)
- *Evidence.* `agentfix.py` reads `agent-flight-recorder` 0.3 logs as files: hash chain always, Ed25519 signatures with `--pubkey`. At least 14 days; high confidence needs signatures and 60 days. No AWS, no network, no finding file: the log and the agent's policy are the input, so there is no `controls.json` row.
- *Contract.* Kind `agent`, at `posturanet/agents/<agent>.<server>.yaml`, outside `contracts.dir` because the gate reads every file there. The edit hook guards it.
- *Fix.* One `deny` rule at the top of the agent's `afr` policy, read back after the edit: everything else must be exactly as it was, and no used tool may match. `mcpconfig.py` narrows an MCP config; whatever the log or the repo doesn't settle becomes a note.
- *PR.* `deliver.push_pr`, one per agent and policy, on branch `posturanet/agent-<agent>-<key8>`. Draft when there are notes or tools to review.
- *Verify.* The recorder names the rule that refused a call, so a refusal by `posturanet-never-used-*` is the regression signal. PASS needs every `must_allow` tool to have worked.

## 15. Testing strategy
| Layer | Tooling | Must cover |
|---|---|---|
| Unit | pytest | Every model, confidence rules, periodicity, idempotency key, license verify, redaction |
| Property | hypothesis | Synthesis: result satisfies the contract; minimality; deny never violated |
| AWS fakes | moto + recorded Logs Insights fixtures | Collectors, read-only allowlist (mutating calls raise) |
| GitHub fakes | respx | PR create/update, duplicate detection, check runs |
| Terraform | fixture repos under `tests/fixtures/tf/*` with local state | Locator, plan scope, render style |
| Integration (nightly) | Real AWS sandbox on credits | End-to-end on a live SG with traffic generators |
| Benchmark | `bench/` | PosturaNet vs baseline fixes on 35 synthetic SG, S3 and IAM cases with written ground truth: outages, unneeded stops, scope (`python -m bench`, verdicts pinned in `tests/unit/test_bench.py`) |
| Replay | `replay/` | Real attack traffic (Hornet 40, not in the repo) plus synthetic legit users: legit sources blocked, captured sources still allowed (`python -m replay.hornet40`) |
| Mock AWS smoke | `sandbox/ci/smoke.sh` + moto | Fix, real `terraform plan`, apply, clean plan. Mechanics only: no real flow logs |

**Release gate:** zero wrongly-reported-safe results across unit, property, integration and benchmark.

## 16a. R1.6 attribute-fix notes
**Pipeline.** `ingest` maps a catalog control to `config_attribute`. `locate` narrows id/ARN matches to the catalog's resource types (first type preferred, e.g. `aws_s3_bucket_versioning` before `aws_s3_bucket`); `scope: account` rows match the one resource of that type in state. `evidence` and `contract` are SKIPPED. `fix` edits the block with `configfix/hcl_attrs.py` (a scanner, not a parser). `validate` reuses guardrails, fmt and plan scope, adds `recheck` on the edited code and `plan_matches` on the planned `after` values (`tags_all` ignored). Delivery shares `deliver.github.push_pr` with SG fixes; branch `posturanet/config/<control>-<name>-<key8>`; key `sha256(finding_id + control + diff_sha)`.

**Edits.** New attributes go in as one aligned group after a blank line before the closing brace, so fmt-clean files stay fmt-clean. Existing values are replaced in place, keeping trailing comments. `at_least` never lowers a value; `includes` appends only what's missing. CRLF is preserved.

## 16. R1 implementation notes
Decisions made while building R1. Change them here first if they need to change.

**Run modes.** `--dry-run` makes no AWS, GitHub or `terraform plan` calls and writes nothing. Evidence comes only from `--evidence-file`, and validation is INCOMPLETE by design (plan not run), so a dry run can never open a PR. The default (`check`) runs everything and writes the draft contract into the repo. `--open-pr` also delivers. MCP tools always run as dry runs.

**Evidence file format** (`--evidence-file`), the same rows Logs Insights returns:
```json
{ "enis": ["eni-…"], "window": { "from": "2026-08-01T00:00:00Z", "to": "2026-10-29T00:00:00Z" },
  "missing_hours": ["2026-09-03T10:00:00Z"],
  "records": [ { "srcAddr": "10.0.4.12", "dstPort": "22", "protocol": "6", "hour": "2026-08-01 09:00:00.000", "n": "12" } ] }
```
Without `missing_hours`, coverage counts only hours that have records (conservative). Logs Insights runs one flow query and one coverage query per 7-day chunk; hitting the 10,000-row cap stops the run rather than using partial data.

**Internal vs public.** Exposure decisions use RFC 1918, 100.64.0.0/10 and fc00::/7 explicitly. Python's `is_private` is not used, because it also covers documentation and other special ranges.

**Synthesis scope.** Only rules open to `0.0.0.0/0` or `::/0` are replaced. A contract source already allowed by a remaining rule is not re-covered. `needs_review` sources are kept (the safe direction) and labeled for the reviewer; `not_kept` sources are not covered. When Z3 returns unknown (its 30 s limit, e.g. 70+ sources), an exact tree solver (`solve_nested`) computes the same lexicographic optimum: candidates per port are prefixes, so they nest into a forest and the cover is a knapsack over subtrees. It stops only if that also finds no cover in the quota. `must_deny` entries wider than /8 mean "never contain this network"; narrower ones mean "never overlap". Stops: IPv6 sources that need the open rule, separate rule resources, dynamic or non-literal blocks.

**Invariants.** `allow-observed` is proved with Z3 over 32-bit addresses (no address in a contract source is refused). `deny-internet-<port>` is an exact set check (no rule wider than /8 on that port). Both report `model_scope`: the target group's ingress rules only.

**fmt.** If the target file was not fmt-clean before the change, `fmt` is reported as an optional SKIPPED check, because fmt can't separate our lines from existing ones.

**Plans read only.** `terraform plan` runs with `-lock=false -input=false` in a temp copy. A state lock would be a write to the backend.

**Contract check, two inputs (R1.5).** `gate.check_plan` judges `terraform show -json` output and is exact within `model_scope`. `gate.check_source` judges the HCL in the checkout with the same Z3 allow check and deny set check, offline, for editor and agent hooks. It resolves each contract's address through local `module` blocks to the resource block; remote modules, `dynamic` blocks, non-literal values, prefix lists, a second definition of the resource, and override, `.tf.json` or `.tofu` files in its directory are UNKNOWN, never PASS. So is an edited file whose directory should hold the contracted resource and doesn't. An unexpected error while judging one contract makes that contract UNKNOWN. Separate rule resources (`aws_vpc_security_group_ingress_rule`, `aws_security_group_rule`) in any module reachable through local sources (`locate/modules.py`) are judged with it: one that names the group, directly or through a variable, local or module output, adds its literal rules to the group's, so it can break `must_deny` or keep a `must_allow` source; one that names no group it can resolve and would open a `must_deny` source, or whose values aren't literal, is UNKNOWN. With `--file`, an edit to such a rule file brings the group's contract into scope (#102), and so does an edit to a module call that leads to it (#103). A remote module given the group's id is UNKNOWN. A contract follows its resource through `moved` blocks and a plan's `previous_address`, and stays UNKNOWN until it names the new address (#104). For `iam` contracts, other policies attached to the same principals are judged as well (`iamfix/attach.py`, #105): unreadable ones are UNKNOWN unless a person lists them in the contract's `reviewed_policies`; group membership isn't modeled. Separate rules are also judged in sum, with the group's own, so a range split over many resources breaks `must_deny`. A resource switched off by a literal `count = 0` or empty `for_each` is UNKNOWN; variables there aren't followed. For `s3_public`, bucket policies and public access blocks in every local module count, matched by bucket name or by the bucket resource they refer to. In CloudFormation, `attach.from_template` does what #105 did for Terraform. A group is checked only if it has a contract. Results carry the contract line of each broken rule and the resource's file:line, used for check-run annotations and the `caused by` line.

**Check runs.** One `PosturaNet contract` check run per commit (the PR head SHA, not the merge commit). PASS → `success`, BLOCK → `failure`, UNKNOWN → `neutral` with an explanation. At most 50 annotations. Needs `checks: write`; nothing else is written.

**Agent hook.** `posturanet hook claude-code` reads only the file path, the command and the working directory from the event, runs the source check on the edited file, and answers with `{"decision": "block", "reason": …}` on BLOCK or `additionalContext` on UNKNOWN. It always exits 0, so a PosturaNet error never breaks the agent's session; an unexpected error is reported as UNKNOWN after an edit, or asks the user before a tool runs. Before `Edit`, `Write` or `MultiEdit` on a contract, `.posturanet.yml` or the exceptions file it asks the user. Threats and limits: [security/threat-model.md](security/threat-model.md). The repo root is the nearest directory above the file holding `.posturanet.yml`.

**Idempotency.** Key = `sha256(finding_id + contract_sha + diff_sha)`, where `contract_sha` covers only the rules (not counts or dates). The PR body carries the key and a finding marker; an open PR for the same finding is updated (or left alone if the key matches), never duplicated. Before writing, the base branch's copy of each changed file must equal the local original.

