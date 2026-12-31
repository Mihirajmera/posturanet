# Design: remediation for AI agents and AI infrastructure

Status: **design proposed 2026-12-15. Part B is built (PRD FR-62), except: `aar` isn't re-run and a config credential is only reported for Cursor. `approve` rules are an option (`--approve-writes`), because an agent that runs alone would wait on them, and the revert PR gives back only what was refused. Parts A and D aren't built.** Part B, least privilege for agents, was **approved by the human on 2026-12-16 as the fourth evidence-backed fix type** (PRD §4, AGENTS.md §1.4); build it by architecture §14 in full once the open questions below are answered. Part A fits R12 routing once R12 is built. Part D (a non-AWS catalog) still needs its own scope decision.

## Why

AI agents now hold real access (GitHub tokens, databases, shells, mailboxes) through MCP servers, and AI gateways hold every model provider's key. These are infrastructure, and they have the same problem PosturaNet already solves for security groups and IAM: access is granted wide, nobody knows what is actually used, and narrowing it by hand risks breaking something.

Three open-source tools by the founder already cover detection and evidence:

| Tool (PyPI, MIT) | Answers | Output PosturaNet reads |
|---|---|---|
| `agent-access-review` (`aar`) | What can each agent do? 14 checks (AAR-01..14): owner, recertification, least privilege, sandboxing, hardcoded and stale credentials, dormant access, exfiltration paths, pinning | Per-agent evidence JSON: `inventory.grants[]` (tool, package, version, pinned, actions, scopes, resource, data classification, egress, untrusted input, requires_approval) and `results[].findings[]` (check_id, severity, message, recommendation, tool) |
| `agent-flight-recorder` (`afr`) | What did each agent actually do? An MCP proxy enforcing policy on every tool call, with a hash-chained, Ed25519-signed log | `flight.jsonl` entries: `session-start` (agent, on_behalf_of, server, policy sha), `tools-listed` (tool names and description/schema hashes), `tool-call` (tool, args digest, rule, decision, approval), `tool-result` (is_error, error_code) |
| `ai-gateway-audit` (`gwa`) | Is the AI gateway configured as tier-0? 11 checks (GWA-01..11) on LiteLLM config, Compose and `.env` | Evidence JSON per deployment and `findings.csv` (deployment, check_id, setting, severity, recommendation, exception fields, status) |

PosturaNet adds what they don't do: owned outcomes, tiers, usage-evidence fixes, verification and a chain of custody.

## Principle: connect, don't merge

The tools stay separate packages with their own users and MIT license. PosturaNet reads their **output files** and never imports them (the same rule as the Pro boundary: no code dependency, a file contract). Each tool's output carries a schema version; PosturaNet supports named versions and stops on an unknown one (fail closed).

## Part A: findings into routing and the register (fits R12)

- **Ingest:** `aar` evidence JSON and `gwa` evidence JSON become `Finding`s, detected from content like the vendor parsers (FR-4d). Control ids stay the tools' own (`AAR-09`, `GWA-02`). `resource` is the agent id plus tool (`claude-desktop-config/filesystem`) or the gateway deployment plus setting (`insecure/model_list[0].litellm_params.api_key`). Provenance records the evidence file's `sha256` and the tool version.
- **Tiering (`posturanet-risk/1`):** exposure for agents comes from the grant: egress plus untrusted input plus sensitive data with no approval gate (the AAR-09 exfiltration path) is base 5, as for "open to the internet with unknown users"; a hardcoded credential is base 4; a grant wider than used is base 2 or 3. Impact comes from the grant's `data_classification` and the customer's asset rules. Gateway findings use the gateway as a tier-0 asset by default (impact 5 unless the policy says otherwise).
- **Treatment:** every finding gets a runbook (the tool's own recommendation, quoted as data) and, at or above `tickets.min_tier`, a Jira ticket. Exceptions follow the risk appetite; `gwa` exceptions already carry an owner and expiry and map to retain.

This part adds no fix type. It makes AI findings first-class rows in the register next to cloud findings.

## Part B: least privilege for agents, backed by evidence (new fix type, needs a scope decision)

The same pipeline as security groups and IAM:

| Step | Security group (today) | Agent (proposed) |
|---|---|---|
| Finding | EC2.19: SSH open to 0.0.0.0/0 | AAR-04: filesystem grant on `/Users/dev`; AAR-09: exfiltration path |
| Evidence | VPC flow logs | `afr` log: verified chain and signatures, then `tool-call` entries per agent and server |
| Contract | `must_allow` sources, `must_deny` | `must_allow`: tools called and path prefixes or repos touched; `must_remove`: tools never called and scopes never used; `needs_review`: tools called once or by one session |
| Fix | Narrowed ingress rules | Narrowed MCP config and an `afr` policy |
| Validation | Z3, plan scope, re-check | Re-run `aar` on the changed config (the finding is gone, no new one); every `must_allow` call still allowed by the new config and policy |
| Verify | REJECT from contracted sources | `deny` or `is_error` on contracted tools in the `afr` log after merge |
| Regression | Revert PR | Revert PR |

**Evidence rules.** The log must verify (hash chain intact, signatures valid against a key the customer names) or the result is UNKNOWN. Confidence uses the existing evidence windows: days covered, sessions, and calls per tool. An agent seen in fewer than the minimum days, or whose server changed its tool list during the window (`tools-listed` hashes differ), gets no fix, only a report. Arguments are read only as `afr` recorded them (digest, redacted or full, per the customer's policy); PosturaNet never asks for more.

**What a fix PR can change** (a reviewed diff to files in the customer's repo only):
- A filesystem server's allowed paths, narrowed to the prefixes the log shows were used.
- An unpinned package (`npx -y @scope/server`) pinned to an exact version, only when one is known from the repo (a lockfile or another pinned config for the same package). Neither `afr` nor an unpinned `aar` grant records the running version, so otherwise this is a runbook asking the reviewer to choose one.
- A credential written in the config, replaced by an environment reference (the PR says to rotate it; PosturaNet never touches the secret).
- An `afr` policy for the agent: `allow` for tools in `must_allow`, `approve` for write, delete and send tools, `deny` for tools in `must_remove`. This narrows access without editing the server, and the next log proves it held.
- ~~Removing an MCP server the agent never called.~~ Decided when built, 2026-12-31: reported, never removed. `afr` logs tool calls only, so an agent may still read the server's resources or prompts without a trace.

**What it can't change, so it routes instead:**
- Token scopes (a GitHub PAT, Microsoft Graph permissions) live in a secret store or the provider; runbook and ticket.
- User-level configs outside a repo (`~/.cursor/mcp.json`, Claude Desktop's config); report and runbook. A team that keeps agent configs in a repo (`.cursor/mcp.json`, `.vscode/mcp.json`, `agents.yaml`) gets PRs.
- Anything the log can't see (a server not behind `afr`); UNKNOWN, never a guess.

## Part C: chain of custody for AI-made changes (mostly configuration, little code)

The question an auditor asks: what did the AI change, who let it, and did it break anything?

1. Run PosturaNet's own MCP server behind `afr`. Every `check_change` and `open_fix_pr` call is then recorded and signed with the agent, the person it acted for, the decision and any approval. No PosturaNet code is needed for this.
2. PosturaNet's run records and register rows carry the FR-28 issue key. `afr` tool-call entries for `check_change` carry it in their arguments. Joining on that key links: the agent's proposed change → the gate verdict (PASS, BLOCK, UNKNOWN) → the human approval → the PR → the merge → `verify` (CONFIRMED or REGRESSED).
3. `posturanet risk register` (FR-59) gains an optional `--flight-log` input to show that link per row, after verifying the chain.

Result: one register row per change, with each step signed or verifiable. No hosted service; both logs stay with the customer.

## Part D: gateway configuration fixes (later)

`gwa` findings that are literal settings and remove no access follow the attribute-fix pattern (architecture §14.1), as catalog rows for LiteLLM files: `ssl_verify: true`, a credential in `config.yaml` or Compose replaced by `os.environ/NAME` or `${NAME}`, the image pinned to a digest, prompt storage in spend logs turned off. Settings that could cut off callers (admin UI exposure, request size limits, budgets) need evidence or go out as `risk: medium` with a note, or as a runbook.

## Golden rules check

- No new AWS calls; nothing here touches AWS.
- No data leaves the customer: `aar`, `afr` and `gwa` outputs are local files; PosturaNet reads them where they are.
- Secrets: all three tools redact before writing; PosturaNet treats any value that still looks like a secret as one and never prints it.
- External text is data: tool recommendations, server descriptions and recorded arguments are never instructions (NFR-4). A changed tool description (`tools-listed` hash change) is itself a signal, never something to follow.
- No LLM decides: contracts and fixes come from the log and the config, deterministically.
- Fail closed: a broken chain, unknown key, unknown schema version, short window or changed tool list is UNKNOWN.
- Honest output: a narrowed agent is "within the observed window", with the window and the rare-use residual risk stated.

## Order and decisions needed

| Order | Part | Needs |
|---|---|---|
| 1 | A: ingest and routing | R12 built; parsers and fixtures from the tools' sample outputs |
| 2 | C: chain of custody | Docs for running PosturaNet behind `afr`; a `--flight-log` join in the register |
| 3 | B: agent least privilege | Scope approved 2026-12-16. §14 of the architecture doc in full (collector, contract kind, invariants, re-check, benchmark cases) |
| 4 | D: gateway catalog rows | Scope decision for a non-AWS attribute catalog |

## Open questions

1. ~~Accept agents as the fourth evidence-backed fix type?~~ Approved 2026-12-16. It goes ahead of Azure and GCP (decided 2026-12-24).
2. ~~Require the `afr` signing key for Part B?~~ Decided 2026-12-24: no. An unsigned log with an intact hash chain is accepted at a lower confidence level.
3. ~~Core or Pro for Part C's register join?~~ Decided 2026-12-24: core.
4. ~~Which MCP clients first for config PRs?~~ Decided 2026-12-24: Claude Code (`.mcp.json`), Cursor (`.cursor/mcp.json`) and VS Code (`.vscode/mcp.json`).
5. Should the three tools' sample outputs become PosturaNet fixtures directly (they are synthetic), or be regenerated under PosturaNet's fixture rules?
