# Internal security assessment, December 2026

**This is an internal security assessment, not a penetration test.** The PosturaNet project tested its own code, with AI assistance. No independent party took part, and nothing here is a certification.

- **Date:** 2026-12-24
- **Code:** the `test` branch after 0.5.6 (commit `86ce6d7`). Findings were also run against the released **0.5.6**.
- **Method:** a [threat model](threat-model.md), manual review of the gate, hook, MCP server, parsers and evidence logic, attack tests written before the fixes, mutation fuzzing, and a Bandit scan.
- **Data:** synthetic only. No AWS account, customer data or production system was used.

## Result

The contract gate could be made to say PASS, or say nothing, for changes it should have stopped or marked UNKNOWN. The tables list 29 findings, all fixed. Four gaps stay open: one new, filed as an issue, and three that were already known. **Released version 0.5.6 is affected**; upgrade when the next release is out.

Nothing we found let PosturaNet write to an AWS account, and nothing made it follow instructions in a finding's text.

## Severity

- **High:** a harmful change to a contracted resource gets PASS, or no result, from the check people rely on.
- **Medium:** needs an unusual setup, or weakens one layer while another still holds.
- **Low:** a crash or slow run that fails closed, or hardening.

Status **Fixed** means fixed in the pull request that adds this report, with a test that fails without the fix. "0.5.6" says whether the released version gave the wrong answer when we ran the same test on it.

## Gate, with a Terraform plan

| # | Finding | Severity | 0.5.6 | Status |
|---|---|---|---|---|
| 1 | The internet split into many narrower ranges passed `must_deny` | High | Affected | Fixed: ranges are judged together |
| 2 | A separate ingress rule with protocol `all` wasn't seen as open | High | Affected | Fixed |
| 3 | A rule, inline or separate, or a changed prefix list could open a group through a managed prefix list | High | Affected | Fixed: UNKNOWN |
| 4 | Other spellings of an IAM wildcard passed `must_remove` | High | Affected | Fixed |
| 5 | A separate rule whose range, ports or protocol are known only at apply was ignored | High | Affected | Fixed: UNKNOWN |
| 6 | An open separate rule was ignored when the plan didn't show the contracted group's id | High | Affected | Fixed: UNKNOWN |
| 7 | Ingress rules from the Cloud Control provider (`awscc`) weren't judged | High | Affected | Fixed |
| 8 | Narrowing a separate rule, or moving it to another group, could remove needed access unnoticed | Medium | Affected | Fixed: UNKNOWN |
| 9 | A plan that failed or deferred changes, and JSON that isn't a plan at all, gave PASS | Medium | Affected | Fixed: UNKNOWN or refused |
| 10 | A bucket policy that allows everyone except some (`NotPrincipal`), or everyone under a condition, passed | Medium | Affected | Fixed: BLOCK, UNKNOWN |
| 11 | A bucket policy for a bucket known only at apply, or a second public access block for the bucket, was ignored | Medium | Affected | Fixed: UNKNOWN |
| 12 | IAM `Deny` statements that use `NotAction` or a resource pattern could remove needed access unnoticed | Medium | Affected | Fixed: UNKNOWN |

Block Public Access, which the S3 contract also requires, still stops most public policies at AWS in 10 and 11.

## Gate, from source (offline and in the editor hook)

| # | Finding | Severity | 0.5.6 | Status |
|---|---|---|---|---|
| 13 | Override files, JSON-syntax Terraform and OpenTofu files could change a contracted resource unread | High | Affected | Fixed: UNKNOWN |
| 14 | Resource headers in a valid but unusual spelling weren't seen | High | Affected | Fixed |
| 15 | A commented-out copy of a resource could be judged instead of the real one | High | Affected | Fixed: UNKNOWN |
| 16 | A rule in another file wasn't checked when only that file was edited | High | Affected | Fixed before this assessment ([#102](https://github.com/Mihirajmera/posturanet/issues/102)); not in 0.5.6 |
| 17 | Prefix lists in source rules were ignored | High | Affected | Fixed: UNKNOWN |
| 18 | Deleting or renaming a contracted resource gave no result when checking only the edited file (Terraform, CloudFormation, CDK) | Medium | Affected | Fixed: UNKNOWN |
| 19 | CloudFormation: macros, prefix lists and duplicate keys could hide a change | High | Affected | Fixed: UNKNOWN |

## Contracts, hook and files

| # | Finding | Severity | 0.5.6 | Status |
|---|---|---|---|---|
| 20 | A contract file named `.yml` was silently ignored | Medium | Affected | Fixed |
| 21 | A crash in the Claude Code hook let the edit through without a word | High | Affected | Fixed: asks, or reports UNKNOWN |
| 22 | An agent could edit contracts, `.posturanet.yml` or accepted risks without a question | Medium | Affected | Fixed: asks a person |
| 23 | Several destroy or unreviewed-apply commands weren't recognised | Medium | Affected | Fixed for the known ones; see limits |
| 24 | `contracts.dir`, or a resource address with path characters, could place a contract file outside its folder | Medium | Affected | Fixed: stops |
| 25 | A module source or symlink could lead the fix to code outside the repo | Medium | Affected | Fixed: stops |

## Malformed and very large input

| # | Finding | Severity | 0.5.6 | Status |
|---|---|---|---|---|
| 26 | Malformed findings, HCL, contracts and CIDRs crashed with a traceback | Low | Affected | Fixed: clear error or UNKNOWN |
| 27 | Very deep JSON or YAML crashed | Low | Affected | Fixed |
| 28 | A CloudFormation template with nested aliases could expand without limit | Low | Affected | Fixed: size limit |
| 29 | A search pattern written during this assessment could be made very slow by many comments in a row | Low | Never released | Fixed before merge |

## Open

| Finding | Severity | Tracked in |
|---|---|---|
| An unconfirmed internet source that keeps coming back stays open in the draft fix until a person decides. It is listed in the contract and the PR is labelled `needs-review` | Medium | [#110](https://github.com/Mihirajmera/posturanet/issues/110), a design decision; fixed after 0.5.7: the PR is a draft and the check UNKNOWN until then |
| Separate rules declared in another module aren't judged from source | High | [#103](https://github.com/Mihirajmera/posturanet/issues/103), known before; fixed after 0.5.7 |
| A contracted resource that moves to a new address (`moved`, `count`, `for_each`) isn't followed in a plan | High | [#104](https://github.com/Mihirajmera/posturanet/issues/104), known before; fixed after 0.5.7 |
| Extra IAM policies attached to a contracted principal aren't judged | High | [#105](https://github.com/Mihirajmera/posturanet/issues/105), known before; fixed after 0.5.7 |

Each has a strict expected-failure test, so the test suite tells us when the gap closes.

## What held

- Internet traffic never reached `must_allow` on its own, and flooding never widened a rule past `max_prefix_public`.
- Instruction-like text in a finding changed nothing but that text, and terminal control characters are removed.
- The MCP server refused paths and symlinks outside its folder.
- Replacing or deleting a contracted group, dynamic blocks and non-literal values were already BLOCK or UNKNOWN.

## Fuzzing and static analysis

- Local mutation fuzzing after the first fixes: 14,000 ingest inputs, 6,500 HCL inputs and 3,000 gate and HCL target runs with no unhandled crash. Earlier runs found the crashes in row 26, and the first ClusterFuzzLite run in CI found two more, in findings that aren't UTF-8 or hold an impossible date.
- Three Atheris targets (`fuzz/`) run through ClusterFuzzLite on pull requests and on a schedule.
- Bandit 1.8.6 runs in CI. The baseline holds 16 reviewed results (14 at the time of the assessment): list-argument shell-outs to fixed tools, one HTTPS-only request, one query built from validated values, and strings that aren't secrets.

## Known limits

- The gate judges **contracted** resources (plus destructive changes in a plan). A new, uncontracted security group isn't judged.
- A pull request can change its own contracts and settings. Require review with CODEOWNERS on `.posturanet.yml`, `.posturanet/` and the contracts folder.
- The hook's command list is a guard rail, not a sandbox. It doesn't see scripts, aliases or edits made through a shell. Use `contract check --plan` in CI as the check to rely on.
- A plan made with `-target` is judged only for what it holds.
- Resources created inside `aws_cloudformation_stack` or by other tools aren't judged.
- An IAM contract catches a wildcard that is as broad as the one it removed, not several narrower wildcards that add up to nearly the same.
- `cdk synth` and `terraform plan` run the customer's code. See the threat model.

## Not tested

A live AWS account, live GitHub and GitLab APIs, `posturanet-pro`, the website and license service, load on the receiver, and Pulumi gate bypasses in depth. An independent penetration test has not been done.

## Reproduce

```bash
pytest -q tests/unit/test_redteam_gate.py tests/unit/test_redteam_inputs.py tests/unit/test_redteam_evidence.py
```
