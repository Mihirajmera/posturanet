# Threat model

STRIDE per entry point, for PosturaNet's open core as of December 2026. It is the basis of the [internal security assessment](internal-assessment-2026-12.md). Report a vulnerability as described in [SECURITY.md](../../SECURITY.md).

## What we protect

| Asset | Why it matters |
|---|---|
| The answer (PASS / BLOCK / UNKNOWN, and the checks on a fix PR) | A wrong PASS lets a harmful change through with our name on it |
| The customer's AWS account | PosturaNet holds a read-only role; it must never write |
| The repository and its tokens | PosturaNet can open branches and PRs |
| State, plans, logs and findings | They can hold secrets and network details |
| The behavior contracts and `.posturanet.yml` | They decide what the gate allows |

## Trust boundaries

1. **Trusted:** the person who installs PosturaNet, the CI configuration, the installed package, the Terraform / CDK / Pulumi binaries on the machine.
2. **Not trusted:** finding files, all text in the repository, plans, evidence values, tool calls from an AI agent, HTTP responses, and anything sent to the outcome receiver.
3. **Runs customer code by design:** `cdk synth` executes the CDK app, and `terraform plan` executes providers and `external` data sources. Whoever can change that code can run commands on the machine that runs PosturaNet. PosturaNet strips AWS credentials from the environment and turns off instance metadata for `cdk synth`, but it is **not a sandbox**: the code can still use the network, the file system and any other secret on that machine. Run it on a throwaway CI runner, and don't give untrusted pull requests secrets. In CI, `source-only` mode doesn't run `terraform plan`.

The main rule: **what PosturaNet can't judge is UNKNOWN, never PASS.** In CI, UNKNOWN exits with code 3.

## Entry points

S = spoofing, T = tampering, R = repudiation, I = information disclosure, D = denial of service, E = elevation of privilege.

### Finding files (`ingest/`: ASFF, OCSF, Checkov, Trivy, Wiz, Orca, Prisma Cloud)

| | Threat | Control | Left over |
|---|---|---|---|
| S | A fake finding names a resource that has no problem | The fix is computed from code, state and evidence, not from the finding's advice; a person reviews the PR | A fake finding can cost a reviewer time |
| T | Text in a title tries to steer PosturaNet or a reviewer's AI agent | Text is data (NFR-4) and no LLM is called; control characters are dropped; titles in PR bodies lose links, HTML and @mentions | The words themselves still show in the PR |
| D | Huge, deeply nested or malformed file | Typed errors, fuzz target `fuzz_ingest` | No size limit: a very large file uses memory in proportion |

### Repository content (HCL, CloudFormation, CDK, Pulumi)

| | Threat | Control | Left over |
|---|---|---|---|
| T | Code is written so the gate misses a change | See the assessment: spellings, override files, JSON and OpenTofu syntax, macros, aliases and values known only at apply are BLOCK or UNKNOWN | Issues [#103](https://github.com/Mihirajmera/posturanet/issues/103), [#104](https://github.com/Mihirajmera/posturanet/issues/104), [#105](https://github.com/Mihirajmera/posturanet/issues/105) |
| T | A pull request edits or deletes a contract, `allow_destroy` or `allow_exposure` | The Claude Code hook asks a person first; contracts are plain files in the diff | In CI this needs CODEOWNERS on `.posturanet.yml`, `.posturanet/` and the contracts folder |
| I/E | A module path, symlink or `contracts.dir` leads outside the repo | PosturaNet stops when code or a contract resolves outside the repo | |
| D | Alias bombs, deep nesting, patterns that make a search slow | Limits on expanded template size and depth, fuzz target `fuzz_hcl` | |
| E | `cdk synth` or `terraform plan` runs hostile code | Trust boundary 3 | By design |

### Evidence (flow logs, CloudTrail, S3 access logs)

| | Threat | Control | Left over |
|---|---|---|---|
| S/T | Someone sends traffic so a source looks legitimate | Internet sources never go into `must_allow` on their own; scanner-like ones are left out; rules never widen past `max_prefix_public` | Persistent internet sources stay open in the draft fix until a person decides ([#110](https://github.com/Mihirajmera/posturanet/issues/110)) |
| D | Many sources so that no small rule set fits | The fix stops with a reason; no PR | The original open rule stays until someone fixes it |
| T | An `--evidence-file` is edited | The file comes from the operator | PosturaNet can't tell an edited export from a real one |

### MCP server (`mcp/`)

| | Threat | Control | Left over |
|---|---|---|---|
| E | A steered agent asks for files elsewhere on the machine | All tools are read-only; paths outside the folder the server started in are refused, symlinks included | Anything inside that folder can be read |
| T | A plan that isn't a plan, or a partial one | Refused, or UNKNOWN | A plan made with `-target` covers only its targets |

### Claude Code hook (`hooks.py`, `plugin/`)

| | Threat | Control | Left over |
|---|---|---|---|
| E | The agent runs a destroy or unreviewed apply command | Known commands are sent to the user to approve | Patterns are a guard rail, not a sandbox: a script or an alias isn't seen |
| T | The agent weakens the contract it is checked against | Edits to contracts, `.posturanet.yml` and exceptions ask first | An edit made through a shell command isn't seen |
| D | The hook crashes, and the edit goes through | A crash becomes a question or an UNKNOWN | |

### GitHub and GitLab delivery (`deliver/`)

| | Threat | Control | Left over |
|---|---|---|---|
| E | The token is used for more than a PR | Writes only to `posturanet/...` branches; no merge call exists | The token's own scope is up to the customer: use the smallest |
| I | The token or state reaches a log or PR | State and tokens are never logged | |
| R | Who approved a fix? | A person merges; Git keeps the history | |

### Shell-outs (`terraform`/`tofu`, `cdk`, `cfn-lint` and similar)

Fixed binaries with list arguments, never a shell string, and a timeout (T, E). A hostile binary earlier on `PATH` would be run: that machine is already lost.

### License keys and plugins

The open core doesn't check licenses. Paid features load from a separate package through an entry point, so any installed package that registers that entry point runs with PosturaNet's rights, like any Python dependency (E). Install from a hash-pinned lock in CI.

### Outcome share and its receiver (`receiver/`)

| | Threat | Control | Left over |
|---|---|---|---|
| I | The share leaks customer data | Off by default; five fixed fields; `outcomes preview` prints them; the receiver refuses any other field and keeps counters only | |
| S/T | Anyone can post made-up outcomes | Field formats and storage caps | The endpoint has no authentication, so its totals are not evidence. Don't quote them as such |
| D | Flooding | 1 KB body limit and key caps | No rate limit in the code |

## Not covered

The `posturanet-pro` package, the website, the license service, the hosting accounts, and the security of AWS, GitHub or GitLab themselves.
