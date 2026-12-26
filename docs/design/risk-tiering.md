# Design: risk tiering, treatment routing and the risk register

Status: **scope approved by the human on 2026-12-15 ("Yes, write it"); design proposed, not built.** Nothing here ships until this doc is reviewed. PRD R12, FR-56 to FR-60.

## Why

PosturaNet already ends every failed finding in an outcome (fix, runbook, exception, none). It doesn't say how serious each finding is, how fast it must close, or who may accept it. Today a company works that out in a GRC tool or a spreadsheet, from its policies, and then someone copies the result into Jira by hand.

This design lets PosturaNet do that step itself:

1. The company's policies supply **facts**: which assets matter, how much risk it will accept, its deadlines, who may approve.
2. PosturaNet applies **its own fixed, versioned method**, built on international standards, to give each finding a tier.
3. The tier decides the **treatment**: a fix PR, a Jira ticket, an accepted risk with an expiry, or a runbook.
4. The result is a **risk register**, a file generated in CI, where every row shows how its tier was reached and whether the treatment held.

It stays a remediation layer: PosturaNet still never detects issues and never stores policy documents. It runs the policy on the findings other tools send it.

## Principles

- **The method is ours; customers can't change it.** The formula, the scales and the matrix are fixed and versioned (`method: posturanet-risk/1`). Customers set inputs only. That keeps every register comparable and defensible to an auditor.
- **The method is open.** It lives in the open core, so buyers and auditors can read it and recompute any row by hand.
- **Deterministic.** A pure function of its inputs. The same inputs and method version always give the same tier. No LLM is involved (AGENTS.md rule 4).
- **Fail closed.** A missing input never lowers a tier. It is scored at the worst value and the row says `assumed`, so the customer sees what to fill in.
- **Nothing leaves the customer.** No feeds are fetched. Exploit data (CVSS, EPSS, KEV) is read from the finding or from a file the customer supplies (NFR-3).
- **Honest output.** A tier is an estimate from the stated inputs, not a guarantee (NFR-12).

## Standards it follows

| Standard | What we take from it |
|---|---|
| ISO/IEC 27005:2022 | Risk = likelihood × consequence; the four treatments (modify, retain, share, avoid); risk owners and acceptance |
| ISO 31000:2018 | Risk appetite and acceptance criteria set by the organization |
| NIST SP 800-30 r1 | Semi-quantitative 5-level likelihood and impact scales; the likelihood/impact lookup matrix (Appendix I) |
| NIST CSF 2.0 | Govern / Identify outcomes the register supports (GV.RM, ID.RA) |
| ISO/IEC 27001:2022 Annex A | Control references and the Statement of Applicability |
| CVSS v4, FIRST EPSS, CISA KEV | Exploitability inputs, when the finding carries a CVE |
| NIST OLIR | Public crosswalks between frameworks for the control catalog |

ISO text is copyrighted: we ship control **identifiers** (`A.8.20`) and our own short wording, never ISO's text.

## The method (`posturanet-risk/1`)

### Likelihood, 1 to 5

Start from **exposure**, using what PosturaNet sees itself where it can:

| Base | Exposure |
|---|---|
| 5 | Open to the internet (or to anonymous/any principal) **and** the evidence shows use from sources the contract doesn't cover |
| 4 | Open to the internet or any principal; no evidence window, or the evidence shows only known users |
| 3 | Open beyond the owning team: whole VPC, organization, peered or cross-account |
| 2 | Limited to named sources or principals, wider than the contract needs |
| 1 | Not reachable as deployed (for example a security group attached to nothing) |

Then adjust, at most once each, and clamp to 1..5:

- **+1** if the finding names a CVE that is in CISA KEV, or has EPSS ≥ 0.10.
- **−1** if the risk policy declares a compensating control for this asset or control and names how it is checked (for example a WAF in front). The row shows it.

### Impact, 1 to 5

Impact is the asset's highest rating across confidentiality, integrity and availability (each 1..5), from the first matching rule in the risk policy's `assets` list. A regulatory scope (`pci`, `hipaa`, `gdpr`, ...) raises it to at least 4. No matching rule: impact 5, marked `assumed`.

### Tier

A lookup, not a multiplication (NIST SP 800-30 Appendix I style):

| Likelihood ↓ / Impact → | 1 | 2 | 3 | 4 | 5 |
|---|---|---|---|---|---|
| **5** | Medium | High | High | Critical | Critical |
| **4** | Low | Medium | High | High | Critical |
| **3** | Low | Medium | Medium | High | High |
| **2** | Low | Low | Medium | Medium | High |
| **1** | Low | Low | Low | Medium | Medium |

The method version, every input and its source, and every adjustment go into the register row.

### Worked examples

| Finding | Likelihood | Impact | Tier |
|---|---|---|---|
| EC2.19: SG opens 0.0.0.0/0:22 on the payments bastion; flow logs show SSH from 412 addresses outside the contract | 5 (internet + unknown sources) | 5 (asset rule `tag:data=pci`) | Critical |
| Same control on a dev box; flow logs show only the office range | 4 (internet, known users only) | 2 (`tag:env=dev`) | Medium |
| S3.8: bucket without Block Public Access, policy allows the org only, no matching asset rule | 3 (organization) | 5 assumed | High, row says "impact assumed: classify this bucket" |
| IAM.21: role with `s3:*`, last-accessed shows 3 of 40 actions used; WAF declared but not relevant to IAM | 2 (named principals, wider than used) | 4 (`account:prod`) | Medium |

## Customer inputs: `risk-policy.yaml`

One reviewed file in the repo (or the org config repo with the Pro org gate). It holds facts from the company's own policies, not a formula.

```yaml
method: posturanet-risk/1          # must match a version this PosturaNet knows; else stop

assets:                            # first match wins; impact = max(c, i, a)
  - match: { tag: { data: pci } }
    c: 5
    i: 5
    a: 4
    scope: [pci]
  - match: { account: "123456789012" }
    c: 4
    i: 4
    a: 4
  - match: { tag: { env: dev } }
    c: 2
    i: 2
    a: 1

applicability:                     # Statement of Applicability: out-of-scope controls are logged, not tiered
  out_of_scope:
    - control: "A.7.*"
      reason: "No physical premises; cloud-only"

compensating:
  - control: EC2.19
    match: { tag: { waf: enabled } }
    check: "WAF web ACL attached (aws_wafv2_web_acl_association in the same stack)"

appetite:                          # what may be accepted, by whom, for how long
  Critical: { accept: false }
  High:     { accept: true, approvers: ["@security-leads"], max_days: 30 }
  Medium:   { accept: true, approvers: ["@team-owner"], max_days: 90 }
  Low:      { accept: true, approvers: ["@team-owner"], max_days: 365 }

sla_days: { Critical: 7, High: 30, Medium: 90, Low: 180 }

tickets:
  provider: jira
  url: https://example.atlassian.net
  project: SEC
  min_tier: Medium                 # Low findings go in the register only
```

Validated with a Pydantic model; an unknown key, an unknown method version or a broken rule stops with the line number (fail closed).

**Getting there from PDFs:** v1 ships templates (SOC 2 and ISO 27001 starting points) and the customer writes the file. A helper that drafts it from policy documents is out of scope for v1. If ever built, it only drafts a PR for a human to review; it never feeds the method directly.

## Treatment routing (ISO 27005)

| Treatment | PosturaNet outcome | Chosen when |
|---|---|---|
| Modify | Fix PR, then `verify` | The control has a fix type or catalog row and the fix passes validation |
| Share | Jira ticket (with the runbook) to the owner located for the resource | No code fix, or the fix stopped; and tier ≥ `tickets.min_tier` |
| Retain | Accepted risk with an owner and expiry | An exception exists, its approver is allowed for the tier, and it is within `max_days`; never for a tier with `accept: false` |
| Avoid | Runbook to remove the resource or feature | Only when a human picks it; PosturaNet never proposes deleting things |

An exception that breaks the appetite (wrong approver, expired, or tier not acceptable) is **not** honored: the finding goes back to Modify or Share, and the register says why. Accepted risks are re-checked at expiry.

## The risk register (FR-59)

`posturanet risk register` reads findings, run records, exceptions and `risk-policy.yaml`, and writes `risk-register.json` and `risk-register.md`. It is a file generated in CI, the same pattern decided for the team-view closure report (2026-11-30): no hosted service, no database, sends nothing.

Each row:

| Field | Example |
|---|---|
| `issue` | `EC2.19@aws_security_group.bastion` (the FR-28 issue key) |
| `controls` | `EC2.19`; with the Pro catalog also `ISO27001:A.8.20`, `SOC2:CC6.6`, `NIST-CSF:PR.IR-01` |
| `tier`, `method` | `Critical`, `posturanet-risk/1` |
| `likelihood` | `5` with inputs: exposure `internet`, evidence `412 unknown sources over 30 days` |
| `impact` | `5` with inputs: asset rule `tag:data=pci` (c5 i5 a4, scope pci) |
| `treatment` | `modify` |
| `owner` | from locate (CODEOWNERS / tags) |
| `due` | first seen + SLA (2026-12-22) |
| `outcome` | `fix PR #214, merged; verify CONFIRMED 2026-12-19` |
| `status` | `open`, `treated`, `accepted until <date>`, `overdue`, `verified` |
| `assumed` | inputs that were missing and scored at their worst |

Rows are sorted by tier then due date; the JSON uses canonical ordering so the file diffs cleanly between runs. With the Pro `evidence` flag the register can be signed like OSCAL evidence (FR-35).

## Jira delivery (FR-60)

- REST API v3, Jira Cloud or Data Center. Token from `JIRA_API_TOKEN` (and `JIRA_EMAIL` for Cloud), held as a CI secret by the customer. PosturaNet writes only to the configured project.
- One ticket per issue, found again by an issue-marker label (`posturanet-<sha>`) like PRs (FR-28): created once, then updated in place; never duplicated.
- Content: tier, due date from the SLA, the register row's reasoning, the runbook, the resource and owner. Finding text is quoted as data and escaped (NFR-4).
- When `verify` confirms a fix or the finding stops failing, the ticket gets a comment and moves to a done status only if the policy names one (`tickets.done_status`); otherwise a human closes it.
- `--dry-run` prints the ticket instead of creating it.

## What changes in the code (when built)

| Piece | Where | Notes |
|---|---|---|
| `RiskPolicy` model and loader | `models/`, `risk/policy.py` | Pydantic, strict |
| Method `posturanet-risk/1` | `risk/method.py` | Pure function; hypothesis property tests: a missing input never lowers a tier, the tier never drops when likelihood or impact rises |
| Treatment routing | `risk/route.py` | Uses existing outcomes and exceptions |
| Register | `risk/register.py`, CLI `risk register` | Reads run records; shares the reader with the team-view closure report when that is built |
| Jira | `deliver/jira.py` | Same shape as `deliver/gitlab.py` |
| Control catalog | Pro (extends FR-36 mapping) | Core register shows the detector's control ids only |

No new AWS calls. No new data leaves the process except the Jira tickets the customer configures.

## Core and Pro

- **Core:** the method, `risk-policy.yaml`, routing, the register. Open so it can be trusted and adopted. Jira delivery is Pro (decided 2026-12-24).
- **Pro:** the cross-framework control catalog in the register (ISO 27001, SOC 2, NIST CSF, CIS, PCI), the signed register, and org-wide policy through the org gate.

## Open questions for review

1. Are the exposure bases right for all three fix types and the attribute catalog? Attribute fixes (encryption, logging) mostly have no network exposure: proposal is base 2 unless the setting makes data public.
2. Should the EPSS threshold be 0.10, or configurable within a fixed range?
3. ~~Is Jira delivery core or Pro?~~ Decided 2026-12-24: Pro. The register itself stays core.
4. ServiceNow and Linear after Jira, or wait for a customer to ask?
5. ~~First template packs?~~ Decided 2026-12-24: SOC 2 and ISO 27001 together.
