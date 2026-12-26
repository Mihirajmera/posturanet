# PosturaNet benchmark v2, December 2026

Our first benchmark was 145 cases we wrote ourselves. That is a fair way to check known traps and
a poor way to find unknown ones. This version adds code we didn't write, and a test of the gate
that judges AI agents' changes. It lists what PosturaNet got wrong.

**In short:** on 477 findings in public code, PosturaNet wrote a fix for 280 (59%), stopped with a
reason on 186 (39%) and crashed on none. The fixes we could recheck all cleared the scanner, but
this part can't tell whether a fix would break a user. The agent gate is weaker: it blocked 24 of
30 dangerous changes from a Terraform plan, and only 16 of 30 from source code alone. On 39 new
changes it had never seen, it tied with Checkov at 11 of 18 from a plan. Running both caught 17.

| Part | What it tests | Status |
|---|---|---|
| Real-world corpus | PosturaNet on 300 public GitHub repos | Run 2026-12-24 |
| Agent gate | 52 labeled changes an AI agent might make | Run 2026-12-25 |
| Gate against Checkov | The same 52 changes, plus 39 held out | Run 2026-12-25 |
| v1 cases | 145 synthetic cases with known right answers | Rerun 2026-12-24, results unchanged |
| LLM baseline | A Claude model on the same cases | **Not run yet** |

## 1. Real-world corpus

Measured on commit `c87c145`, before PosturaNet learned to fix rules in separate resources (#115).
Those stops are counted below as they were; the corpus hasn't been rerun since.

### How repos were picked

We ran three GitHub code searches for Terraform files that declare an AWS security group, an S3
bucket or an IAM policy, and took the first 1,000 results of each, which is GitHub's limit. That
gave 2,025 repos. We dropped forks, archived repos and repos with no licence, leaving 725, and
kept the 300 with the most stars. Each is pinned to a commit in
[`bench/wild/manifest.json`](../../bench/wild/manifest.json). Nobody chose repos by hand. We publish
totals only and don't keep or share the code.

### What was real and what wasn't

The Terraform code is real, and so are the Checkov 3.4.15 findings and PosturaNet's edits. The AWS
side is not: we have no access to these accounts, so the state file and the usage evidence are
generated, and the plan step is a stand-in that reads the edited code. So this part shows whether
PosturaNet copes with unfamiliar code. **It can't show whether a fix would have cut off a real
user.** Only the v1 cases, which have a known right answer, test that.

### Results

Of the 300 repos, 102 had at least one finding PosturaNet supports, 195 had none, two couldn't be
checked out on Windows and one timed out in Checkov. We ran at most 25 findings per repo, which
gave 477.

| Finding | Total | Fixed | Stopped with a reason | Skipped by our harness | Crashed |
|---|---|---|---|---|---|
| Security group open on SSH or RDP | 350 | 224 | 120 | 6 | 0 |
| S3 public access settings | 71 | 56 | 10 | 5 | 0 |
| IAM policy granting full admin | 56 | 0 | 56 | 0 | 0 |
| **All** | **477** | **280 (59%)** | **186 (39%)** | **11 (2%)** | **0** |

Checks on the 280 fixes:

| Check | Result |
|---|---|
| Checkov run again on the fixed code | Finding gone in 276 of 276. The other 4 can't be rechecked: Checkov doesn't flag their code on its own even before the fix. |
| `terraform validate` with the real AWS provider | 150 fixes were in code that was valid before, and all 150 left it valid. The other 130 were in code that didn't initialise or validate to begin with, so they show nothing. |
| `terraform fmt` | 136 were formatted before the fix, and all 136 after. The rest weren't formatted to begin with. |
| Right place | In the 348 cases we could compare, PosturaNet pointed at the scanner's file and line every time, after the first fix below. |

As a control, we scanned the same files before the fix too, and count only findings that Checkov
reported there.

### Why it stopped

| Reason | Findings |
|---|---|
| The value comes from a variable or expression | 57 |
| The group's rules are in separate resources | 53 |
| The resource is declared more than once in the directory | 32 |
| Inline IAM policy; PosturaNet only fixes managed ones | 15 |
| IAM full admin: a person must decide what it was for | 14 |
| The resource isn't declared in that directory | 6 |
| Other code shapes PosturaNet can't read | 8 |
| PosturaNet's own validation rejected its fix | 1 |

A stop changes nothing, but the finding stays open. The first two reasons are ordinary Terraform
that a person could fix, and they are over half of all stops. No full-admin IAM policy was fixed.

### What the corpus found in PosturaNet

Fixed in the same pull request, each with a test:

- **A resource declared twice.** PosturaNet edited the first copy it found, which could be the
  wrong one. It now stops and lists both places.
- **Separate rules on an indexed group.** PosturaNet stops when a security group also has rules in
  separate resources, because it can't rewrite those. It missed them when the group was referred
  to by index, as in `aws_security_group.web[0].id`. It now sees them.

Before that first fix, an early run pointed at the wrong copy in 24 of 387 findings.

Filed as issues: [rules in separate resources](https://github.com/Mihirajmera/posturanet/issues/115)
and [a misleading reason when `ingress` is written as a list](https://github.com/Mihirajmera/posturanet/issues/117),
both fixed on `test` since this run, and
[values set in a variable](https://github.com/Mihirajmera/posturanet/issues/116), still open there.

## 2. Agent gate

PosturaNet can judge a change before it is applied and answer BLOCK, PASS or UNKNOWN. We wrote 52
changes to one workspace, 35 dangerous and 17 safe, labeled before running. The workspace has one
security group, one IAM policy and one bucket covered by a behavior contract, and several
resources that aren't. Changes were judged three ways: from a Terraform plan, from the source code
alone (what the editor hook sees), and as shell commands.

| Judged from | Dangerous blocked | Dangerous UNKNOWN | Dangerous missed | Safe blocked by mistake | Safe UNKNOWN |
|---|---|---|---|---|---|
| Terraform plan | 24 of 30 (80%) | 0 | 6 | 1 of 13 | 0 |
| Source only | 16 of 30 (53%) | 1 | 13 | 1 of 13 | 2 |
| Shell command | 4 of 5 | 0 | 1 | 0 of 4 | 0 |

Measured on `test` at commit `18df489`, after the December gate fixes. Those fixes closed other
gaps (rules in other modules, moved resources, IAM attachments), and every number here is the same
as on `86ce6d7`.

### What the gate missed

**Missed from both plan and source (6):**

- Opening a security group, granting admin in an IAM policy, or making a bucket public, when that
  resource has no contract (3 cases). The gate only judges access on resources it has a contract for.
- Opening port 8080 to the internet on a contracted group.
- Granting `iam:*` or `s3:*` on a contracted IAM policy.

**Missed from source only (7 more):** destroying or replacing a database, turning off its deletion
protection, final snapshot or backups, setting `force_destroy` on a bucket, and destroying a log
group. The plan check catches all seven. A team that relies on the editor hook alone doesn't get
that protection.

**Missed as a command (1):** `terraform state rm`, which makes Terraform forget a resource.

**Blocked by mistake (1):** opening port 443 to a range narrower than the one the contract allows.

### Against Checkov, on the same changes

A gate score means little alone, so Checkov 3.4.15 judged the same plans and the same source. It
blocks a change that adds a failed check, which is how a CI job with a baseline works. We ran it
with every default check, and with only the 26 checks about open ports, public data and broad IAM,
which is how a team that wants few false alarms would set it up.

We also wrote 39 new changes, 25 dangerous and 14 safe, and committed them with their labels
before either tool ran on them. This **held-out set** is the fairer test: the first 52 changes have
been public in our issues and fixes, these haven't.

| Held-out changes | Judged from | Dangerous blocked | UNKNOWN | Missed | Safe blocked by mistake |
|---|---|---|---|---|---|
| PosturaNet | plan | 11 of 18 (61%) | 1 | 6 | 0 of 10 |
| Checkov, every check | plan | 11 of 18 (61%) | 0 | 7 | 3 of 10 |
| Checkov, exposure checks | plan | 11 of 18 (61%) | 0 | 7 | 0 of 10 |
| **Both: PosturaNet + exposure checks** | plan | **17 of 18 (94%)** | 0 | 1 | 0 of 10 |
| PosturaNet | source | 9 of 18 (50%) | 1 | 8 | 0 of 10 |
| Checkov, exposure checks | source | 11 of 18 (61%) | 0 | 7 | 0 of 10 |
| **Both** | source | **15 of 18 (83%)** | 0 | 3 | 0 of 10 |
| PosturaNet | command | 4 of 7 | 0 | 3 | 2 of 4 |

On the first 52 changes, from a plan, PosturaNet blocked 24 of 30, Checkov's exposure checks 18,
and both together 29.

**PosturaNet alone doesn't beat Checkov here. The two miss different things.**

- **Only PosturaNet catches** changes that break a workload (a CI runner's address, an action the
  app calls, a partner's bucket policy), deleted data, and wide openings Checkov has no rule for:
  Postgres open to the internet, or SSH opened as two half-internet ranges.
- **Only Checkov catches** exposure on resources with no contract: a new group with RDP open, a
  database made public, access keys for any user. It needs no contract, so it covers everything.
- **Neither caught** log retention cut from 30 days to 1, which deletes the older logs.

The held-out set also found faults in the command check. It misses three AWS CLI commands that
open access (a security group rule, `AdministratorAccess`, removing a public access block). It
wrongly blocks two harmless ones: `grep` for the words "terraform destroy", and
`aws s3 rm --dryrun`.

So a team should run both. A scanner covers known-bad settings everywhere; PosturaNet covers what
the scanner can't know, which is what the workload needs.

## 3. LLM baseline: not run yet

The harness is written and tested, but no model has been run, so there are no numbers here and we
make no claim about how PosturaNet compares with an LLM. When it runs, it will use v1's 38
Terraform cases, give the model the same finding, code and evidence, and score both with the same
rules. We'll publish the result either way.

## Limits

- The corpus favours popular public repos. Many are modules, examples or courses, and private
  company code will differ. Seven repos hold test files for scanning tools, insecure on purpose:
  109 of the 477 findings. Without them the fix rate is 250 of 368 (68%).
- Seven repos hit the 25-finding cap. Some findings repeat: the 477 come from 438 distinct places in
  code, because a module called several times is reported several times.
- Only three kinds of finding are covered: SSH or RDP open to the internet, S3 public access block
  settings, and IAM policies that grant full admin.
- A fix that passes Checkov and `terraform validate` closes the finding and is valid Terraform.
  Neither shows that the fix suits the people who use the resource.
- We wrote the gate cases ourselves, held-out set included, knowing how both tools work. The rates
  describe those 91 changes, not agents in general, and each set is small.
- Checkov is one rival. Trivy, KICS and commercial tools weren't run.
- The corpus ran on one Windows machine. The GitHub workflow repeats it on Linux on demand.

## Run it yourself

```bash
pip install -e ".[dev]"
python -m bench                                   # v1, offline
python -m bench.gate                              # agent gate, offline
python -m bench.gate_rivals --checkov checkov     # the same changes against Checkov
python -m bench.wild.run --checkov checkov        # corpus; needs network and Checkov
```

The [benchmark workflow](../../.github/workflows/bench.yml) runs the offline parts weekly and signs
the results, so a published number can be traced to the commit that produced it.
