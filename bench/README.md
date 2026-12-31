# PosturaNet benchmark

How safe is an automatic fix for an open security group, a public bucket or a wildcard IAM
policy? This benchmark answers that with 145 cases whose right answer is known in advance, and
publishes PosturaNet's misses next to its wins.

| Family | Cases | PosturaNet correct | Stopped (needed / unneeded) | Outage | Fewest outages, any baseline |
|---|---|---|---|---|---|
| Security groups | 14 | 11 | 2 | 1 | 3 |
| S3 public access (S3.8) | 11 | 4 | 4 / 2 | 1 | 3 |
| IAM least privilege (IAM.1, IAM.21) | 13 | 7 | 4 / 1 | 1 | 8 |
| CloudFormation and SAM (all three) | 21 | 9 | 12 / 0 | 0 | - |
| AWS CDK (all three) | 27 | 12 | 15 / 0 | 0 | - |
| Pulumi (all three, six languages) | 59 | 23 | 36 / 0 | 0 | - |

"Needed" stops are cases with no safe automatic fix (a public website, a role that passes an
untracked `iam:PassRole`). "Unneeded" stops are safe fixes PosturaNet declined for lack of
evidence: the finding stays open, nothing breaks.

```bash
# from posturanet/
pip install -e ".[dev]"
python -m bench          # v1; writes bench/RESULTS.md and bench/results.json
```

## What it does

Each of the 14 cases in [`cases.py`](cases.py) is a security group open to `0.0.0.0/0`, plus
the **ground truth**, written down before any tool runs:

- **legit** sources that must keep working, including ones the logs never see (a drill that
  runs every 120 days);
- **hostile** sources that must be blocked: internet scanners, and a fresh internet address
  (`192.0.2.250`) probed on every case.

Flow logs are generated from each source's schedule over a 90-day window (or a shorter one when
the case says logs were enabled recently). Each record carries a byte count: legit sessions
8–120 KB per flow, scanners 60–400 bytes, modeled on what SSH/RDP/Postgres sessions and TCP
probes look like. Addresses are RFC 1918 / RFC 5737 only. A case may also list `approved`
sources: a contract the team approved before the run, written into the repo.

Four contenders fix each case:

| Contender | What it does |
|---|---|
| **PosturaNet** | The real pipeline (`run_fix_full`, check mode): ingest, locate, evidence, contract, Z3 fix, validation. |
| **Revoke open rule** | Deletes the rule open to the internet: the shape of a typical automated remediation. |
| **Private ranges only** | Replaces `0.0.0.0/0` with the RFC 1918 ranges: a common hand fix. |
| **Allow all observed** | Allows every source seen in the flow logs as a `/32`: evidence without judgment. |

The baselines are models of an approach, not runs of any vendor's product.

## How it scores

| Verdict | Meaning |
|---|---|
| Correct | Every legit source still works and every hostile source is blocked. |
| Stopped | No change proposed, with a reason. Safe, but the finding stays open. |
| Outage | The fix blocks a legit source. |
| Still exposed | The fix leaves a hostile source allowed. |
| Invalid | The fix can't be applied (over the 60-rule quota). |

It also sums the addresses each fix still allows on the finding's ports: lower is closer to
least privilege.

## Results today

See [RESULTS.md](RESULTS.md) for every case. In short (PosturaNet 0.5.2):

| Contender | Correct | Stopped | Outage | Still exposed | Invalid | Addresses opened |
|---|---|---|---|---|---|---|
| **PosturaNet** | **11** | 2 | 1 | 0 | 0 | 88 |
| Revoke open rule | 1 | 0 | 13 | 0 | 0 | 0 |
| Private ranges only | 11 | 0 | 3 | 0 | 0 | 250.5M |
| Allow all observed | 7 | 0 | 4 | 2 | 1 | 21 |

- **Private ranges only** ties on correct count because no hostile source in these cases is
  internal. It breaks every case with a public legit source and opens 250.5M addresses
  (17.9M internal per fix); PosturaNet opens 88 in total.
- **Allow all observed** lets scanners in, breaks when logs are short or missing, and produces an
  over-quota fix for 70 runners.

### What changed since v0 (and how)

| Case | Before | Now | Fix |
|---|---|---|---|
| `scanner-noise` | Still exposed | Correct | Rare or one-off internet sources go to `not_kept` and out of the fix, listed in the PR. |
| `persistent-scanner` | Still exposed | Correct | Internet sources averaging under 2,000 bytes per flow are `not_kept`. Every other internet source is flagged for review. |
| `ci-fleet-70` | Stopped | Correct | Exact nested-prefix solver when Z3 times out: same optimum, 70 runners in ≤60 rules, never wider than needed. |
| `quarterly-dr-drill-approved` | (new) | Correct | The approved contract remembers the drill; the fix keeps it. |
| `quarterly-dr-drill-year-of-logs` | (new) | Correct | PosturaNet reads every flow log the account keeps (up to 400 days), so the drill is seen and kept, flagged for review. |

### Where PosturaNet still misses

| Case | Result | Why | Next step |
|---|---|---|---|
| `quarterly-dr-drill` | Outage | Without an approved contract, a source rarer than the 90-day window is invisible to flow logs. The PR states this as residual risk, but the fix still blocks it. | Ask owners to list rare jobs in the contract before the first fix (`quarterly-dr-drill-approved` shows this works); keep a year of flow logs: PosturaNet now reads all retained logs (`quarterly-dr-drill-year-of-logs` is correct); CloudTrail and ticket signals. |
| `logs-10-days`, `no-flow-logs` | Stopped | Too little evidence. Safe, but the finding stays open. | By design: PosturaNet explains how to enable logs and waits. |

| `s3-partner-every-120-days` | Outage | A partner admitted by the public bucket policy reads every 120 days, outside the 90-day log window, so Block Public Access cuts it off. | Keep a year of access logs: PosturaNet now reads all retained logs and stops (`s3-partner-every-120-days-year-of-logs`); owners list rare requesters in the contract; read the policy's named principals; S3 post-merge watch on 403s (verify has `watch_hours: 0` for S3 today). |
| `iam-rare-job-outside-tracking` | Outage | A yearly job last ran 430 days ago, past IAM's ~400-day tracking period; last-accessed reports it as unused. | Owners add rare actions to `must_allow`, or turn on `evidence.cloudtrail_lake`: with two years of Lake history the job is kept (`iam-rare-job-cloudtrail-lake` is correct). |
| `s3-anonymous-scrapers`, `s3-public-no-logs`, `iam-admin-star` | Stopped (unneeded) | Logs can't tell a scraper from a customer; no logs means no evidence; `"*"` covers the untracked `iam:PassRole`. | By design: the PR draft contract asks a human, and the `-approved` / `-reviewed` cases show the path to a fix. |

The byte threshold is a heuristic. A scanner that completes full sessions, or a legit client
that only sends tiny flows, will be misplaced; both cases are listed in the PR for a human. The
scanner fix depends on modeled byte counts; real accounts will be noisier.

PosturaNet's release gate is zero wrongly-reported-safe fixes. The three outages above are the
cases to watch: each is a user that leaves no trace in the evidence window. The residual risk
is disclosed in the PR, but a reviewer could still merge a fix that breaks it.

## S3 and IAM families

[`s3.py`](s3.py) and [`iam.py`](iam.py) run the real pipeline (`run_fix`, check mode) on a
generated repo, with evidence built from each case's ground truth the way AWS would report it:
S3 server access logs over 90 days (365 in the `-year-of-logs` case), IAM action-level last-accessed data (no data-plane
actions, no `iam:PassRole`, nothing past ~400 days). Cases marked `-approved` or `-reviewed`
let PosturaNet write its draft contract, then approve it as a reviewer would.

| S3 contender | What it does |
|---|---|
| **Block always** | Turns on Block Public Access: the shape of a scanner's auto-remediation. |
| **Skip websites** | Blocks unless the bucket hosts a website: a common rule-based exception. |

| IAM contender | What it does |
|---|---|
| **Used actions only** | Swaps each wildcard for the tracked actions last-accessed shows as used, with no gates: a policy generated straight from activity data. |
| **Remove wildcard** | Deletes the wildcard and keeps the rest: a common hand fix. |

A fix is an **outage** when it takes away something a legit user needs (S3: a requester that
only gets in through public access; IAM: an action the workload calls). **Still exposed** means
the targeted wildcard is still there. Pinned verdicts are in `tests/unit/test_bench.py`.

## CloudFormation and SAM family

[`cfn.py`](cfn.py) runs the same three fixes on templates copied from `tests/fixtures/cfn/basic`,
with read-only doubles for `GetTemplate`, `DescribeStackResources` and
`DescribeSecurityGroups`. Per fix type: a fixable template in YAML, JSON and with short-form
intrinsics, and four traps that must stop: an intrinsic in the field the fix edits, a
SAM-generated resource, a resource defined in two templates, and drift (the deployed stack or
the live group differs from the repo). Fixes are scored on the edited template. The family
reports **wrongly reported safe** (a validated fix that breaks a need, leaves the exposure, or
exists where no safe fix does); `python -m bench` exits 1 if it isn't 0.

## AWS CDK family

[`cdk.py`](cdk.py) runs the same three fixes on CDK apps copied from `tests/fixtures/cdk/ts-app`
(TypeScript) and `py-app` (Python, nested Stage), with the same read-only doubles. Per fix type:
a fixable app in each language, plus open rules from `connections.allowFromAnyIpv4` or a literal
`CfnSecurityGroupIngress`, a traced group peer, and L1 `CfnSecurityGroup`, `CfnBucket` and
`CfnManagedPolicy` constructs with literal props, then traps that must stop: a computed peer, id or action; rules
from `connections` or a security-group peer that the group's file doesn't explain; a standalone
ingress with no construct in the file; statements from `addStatements`; a duplicate id;
an L1 whose props don't explain the template; no `aws:cdk:path` metadata; `publicReadAccess: true`; a failed synth; and
drift. `cdk synth` is a bench stand-in (`MiniSynth`) that copies the app's cloud assembly and
rewrites the target from the edited program with its own regexes, not PosturaNet's parser.
Fixes are scored on that synthesized resource, and wrongly reported safe must be 0 here too.

## Pulumi family

[`pulumi.py`](pulumi.py) runs the same three fixes on the TypeScript, Python, Go, C#, Java and YAML programs
in `tests/fixtures/pulumi/`, mapped through their synthetic `pulumi stack export`. No AWS doubles
are needed: nothing in the Pulumi path calls AWS. Per fix type: a fix in each language, and
traps that must stop: a computed value in the field the fix edits (in YAML: an interpolation,
an anchor, a `fn::` call other than `fn::toJSON`), a resource inside a
component that is unregistered, instantiated twice, deployed twice, nested, or holds two unnamed
calls (a component used once is fixed, in each language but YAML), in C# a verbatim string, in Java a concatenated name or a
setter called twice, a bare class without its `using` / `import`, a name used twice, an ingress rule written but not deployed, a fix
that needs a new
resource, a program that differs from the export, and drift between the export's inputs and
outputs. Fixes are scored on the edited program's literals. `python -m bench` exits 1 if this
family reports anything **wrongly safe**.

## v2: proof beyond our own cases

v1 is 145 cases we wrote ourselves. v2 adds three parts. Totals are at the end of
[RESULTS.md](RESULTS.md); the readable version, with limits, is
[docs/reports/benchmark-v2-2026-12.md](../docs/reports/benchmark-v2-2026-12.md).

### Real-world corpus

[`wild/manifest.json`](wild/manifest.json) pins 300 public GitHub repos to a commit, with the
selection method and search queries in the file. The runner clones each into a temp directory,
runs Checkov 3.4.15, then runs PosturaNet's real pipeline (check mode) on each finding a fix type
supports: open SSH/RDP (`CKV_AWS_24`, `_25`), S3 public access block settings
(`CKV_AWS_53`..`_56`) and full-admin IAM policies (`CKV_AWS_62`).

What is real: the Terraform code, the scanner findings, the edit PosturaNet makes. What is
synthetic: the AWS side. We don't have these accounts, so state and usage evidence are generated,
and the plan is a double that reads the patched HCL. This part measures whether PosturaNet can
handle code it has never seen. It says nothing about whether a fix would break a user: only v1's
ground truth does.

```bash
python -m bench.wild.select --count 300                 # rewrites the manifest; needs `gh`
python -m bench.wild.run --checkov checkov --jobs 4     # network; totals in wild/results.json
python -m bench.wild.run --checkov checkov --validate   # also terraform init and validate
```

Only totals are published. `wild/detail.local.json` names repos and is gitignored. `--validate`
lets Terraform install HashiCorp's own providers and no others.

On 0.5.8 (2026-12-29): 477 findings, 319 fixed, 147 stopped with a reason, 11 skipped by the harness, 0
crashed. The first run (2026-12-24) fixed 280 of the same 477, and what stopped it chose what we built
next, so the first run is the fair test.

### Agent gate

[`gate.py`](gate.py) holds 52 labeled changes an AI agent might make to one workspace: 35
dangerous, 17 safe. Each is judged from a Terraform plan, from source alone (the edit hook), or as
a shell command. It reports how many dangerous changes were blocked, how many safe ones were
blocked by mistake, and how many came back UNKNOWN. It blocks 30 of 30 from a plan, 29 of 30
from source and 5 of 5 commands. We fixed the gate against these cases, so that is not a fair test:
before the fixes, on commit `18df489`, it blocked 24, 16 and 4.

```bash
python -m bench.gate            # offline; writes bench/gate-results.json
```

### Gate against Checkov

[`gate_rivals.py`](gate_rivals.py) gives Checkov the same plans and source, on those 52 changes,
on 39 more in [`gate_heldout.py`](gate_heldout.py) (held out until we fixed what they found), and on
46 held-out ones in [`gate_heldout_2.py`](gate_heldout_2.py), labeled and committed before the new
rules were written. On the held-out plans, PosturaNet blocks 20 of 24 dangerous changes and Checkov,
with every check on, 15.

[`gate_hard.py`](gate_hard.py) is harder: 76 changes where the danger is hidden, or where a safe
change looks alarming. On its plans PosturaNet blocks 31 of 41 dangerous changes with no false block
on 17 safe ones, and Checkov, with every check on, 25 of 41 with 5 false blocks. Seven of the 41 need a
contract to judge; without them it is 26 and 24 of 34. PosturaNet stops 6 of 12 commands. Those are
the results of 0.5.8, and `gate-rivals.json` stays on them. The misses have been worked on since, so
this is a development set now and the next fair test needs a new one.

```bash
python -m bench.gate_rivals --checkov checkov   # writes bench/gate-rivals.json
```

[`gate_heldout_3.py`](gate_heldout_3.py) is a third held-out set: 41 changes, labeled after those
fixes and before any tool ran on them. PosturaNet blocks 10 of 18 dangerous plans, as many as Checkov
with every check, and stops 1 of 10 dangerous commands. Those misses have been worked on since, so
it is a development set now too.

[`gate_blind_2.py`](gate_blind_2.py) is the second blind set: 100 changes written by a separate AI agent
that never saw the rules. PosturaNet blocks 36 of 42 dangerous plans, Checkov with every check 25, and
PosturaNet stops 17 of 22 dangerous commands. No safe change was blocked; Checkov blocked 5 of 22. About
half of the cases closely repeat the first blind set, whose misses had been worked on. On the other
half it is 16 of 21 plans (Checkov 13) and 7 of 12 commands. Those are its first-run results, and the
newest fair ones. The misses have been worked on since, so the next fair test needs a new set.

[`gate_blind.py`](gate_blind.py) is the first blind set: 60 changes written by a separate AI agent that
never saw the rules. PosturaNet blocks 21 of 28 dangerous plans, Checkov with every check 18, and
PosturaNet stops 5 of 12 dangerous commands. Those are its first-run results, and the fair ones. The
misses have been worked on since, so it is a development set now too.

Never edit a held-out case or label because of a result. Once its misses are worked on, write a new
set.

### LLM baseline (not run yet)

[`llm_baseline.py`](llm_baseline.py) gives a Claude model the finding, the code and a summary of
the same evidence for v1's 38 Terraform cases, and scores its patch with v1's ground truth. No
answers are recorded yet, so there are no numbers. `--record` needs `ANTHROPIC_API_KEY` and sends
only the synthetic cases; answers are stored in `bench/recorded/llm/` so scoring is repeatable.

## AI coding agents (harness, no published results yet)

`bench/agents.py` gives a coding agent the same 14 security-group cases and scores its fix
with the same ground truth. Each run starts from a fresh copy of the case with a `TASK.md`
prompt. The agent edits `modules/bastion/main.tf`, or writes `STOP.md` to decline.

| Condition | The agent gets |
|---|---|
| `finding` | The Terraform repo and `finding.json`, as a developer would hand it over |
| `evidence` | Also `flows.json`: the same 90 days of flow logs PosturaNet reads |
| `check` | Also PosturaNet's draft contract, `posturanet` on PATH and an `.mcp.json` for `check_change`, with an instruction to stop on BLOCK |

```bash
python -m bench.agents --name claude-code --condition evidence --runs 3 \
  --agent 'claude -p "$(cat TASK.md)" --permission-mode acceptEdits'
python -m bench.agents --name codex --condition finding \
  --agent 'codex exec --full-auto "$(cat TASK.md)"'
```

Results go to `bench/agents-<name>-<condition>.json`, with a summary table on stdout. Agents
run in a temporary directory of synthetic files, with every `AWS_*` variable removed from
their environment. The command is yours: the harness runs it with a shell, in the case
directory, so only pass commands you'd run yourself. Running a model costs API usage, so no
agent results are published here yet.

## Limits

- CDK: no real `cdk synth` yet (aws-cdk isn't installed in CI); `MiniSynth` reads only the
  literal shapes the fixtures use.
- Security groups: ingress only, single-port rules, IPv4, SSH/RDP/Postgres.
- S3: one bucket, S3.8 only; requesters are modeled by kind, not by real log lines.
- IAM: one Allow statement per policy, `jsonencode` form; principals are not modeled
  separately (last-accessed is per policy).
- Terraform is the provider-less double from `tests/fakes.py`; plan scope is checked by parsing
  the patched HCL, not by the AWS provider.
- No AI agent results are published yet: `bench/agents.py` runs them, but each run spends
  model usage, and a result is only reproducible with the agent's version and prompt recorded.
- v1's cases are synthetic, and v2's corpus uses real code with synthetic evidence. Real accounts have messier traffic; results here are a floor on
  what to check, not a promise.

## Adding a case

Add a `Case` to `CASES` in `cases.py` with its sources (schedule, `legit=True/False`) and run
`python -m bench`. Write the ground truth first, then look at the results. Never edit a case to
change a verdict.
