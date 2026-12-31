# PosturaNet benchmark v2, December 2026

Our first benchmark was 145 cases we wrote ourselves. That is a fair way to check known traps and
a poor way to find unknown ones. This version adds code we didn't write, and a test of the gate
that judges AI agents' changes. It lists what PosturaNet got wrong.

**In short:** on 477 findings in public code, PosturaNet 0.5.8 wrote a fix for 319 (67%), stopped with a
reason on 147 (31%) and crashed on none. The first run, before we worked on what it found, fixed 280
(59%). The fixes we could recheck all cleared the scanner, but
this part can't tell whether a fix would break a user. The agent gate first
blocked only 24 of 30 dangerous changes from a Terraform plan, and tied with Checkov on changes it
had never seen. We fixed what it missed, then tested it on another new set: it blocked 20 of 24
dangerous plans and none of the 10 safe ones. Checkov, with every check on, blocked 15 and 2.

| Part | What it tests | Status |
|---|---|---|
| Real-world corpus | PosturaNet on 300 public GitHub repos | Run 2026-12-24, again on 0.5.8 on 2026-12-29 |
| Agent gate | 52 labeled changes an AI agent might make | Run 2026-12-25 |
| Gate against Checkov | The same 52 changes, 39 more, and 46 held out | Run 2026-12-25 |
| v1 cases | 145 synthetic cases with known right answers | Rerun 2026-12-24, results unchanged |
| LLM baseline | A Claude model on the same cases | **Not run yet** |

## 1. Real-world corpus

Measured on 0.5.8 (commit `9333cb2`), finished 2026-12-29. The first run, on `c87c145` on 2026-12-24,
found the same 477 findings, so the two can be compared one by one:

| | First run | 0.5.8 |
|---|---|---|
| Fixed | 280 (59%) | **319 (67%)** |
| Stopped with a reason | 186 (39%) | 147 (31%) |
| Skipped by our harness | 11 | 11 |
| Crashed | 0 | 0 |

**The first run is the fair test.** We chose what to build from its stops: rules in separate resources
(#115) and values set in a variable (#116). So 67% shows progress on this code, and code we have never
seen may do worse. 40 findings went from stopped to fixed. One went the other way: 0.5.8 wrongly saw
drift in a group whose all-traffic rule is written with port numbers. That is fixed after 0.5.8.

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
| Security group open on SSH or RDP | 350 | 263 | 81 | 6 | 0 |
| S3 public access settings | 71 | 56 | 10 | 5 | 0 |
| IAM policy granting full admin | 56 | 0 | 56 | 0 | 0 |
| **All** | **477** | **319 (67%)** | **147 (31%)** | **11 (2%)** | **0** |

Checks on the 319 fixes:

| Check | Result |
|---|---|
| Checkov run again on the fixed code | Finding gone in 315 of 315. The other 4 can't be rechecked: Checkov doesn't flag their code on its own even before the fix. |
| `terraform validate` with the real AWS provider | Not run again on 0.5.8. In the first run, 150 of the 280 fixes were in code that was valid before, and all 150 left it valid. The other 130 were in code that didn't initialise or validate to begin with, so they show nothing. |
| `terraform fmt` | 151 were formatted before the fix, and all 151 after. The rest weren't formatted to begin with. |
| Right place | In the 371 cases we could compare, PosturaNet pointed at the scanner's file and line every time, after the first fix below. |

As a control, we scanned the same files before the fix too, and count only findings that Checkov
reported there.

### Why it stopped

| Reason | Findings |
|---|---|
| The value comes from a variable or expression | 60 |
| The resource is declared more than once in the directory | 32 |
| Inline IAM policy; PosturaNet only fixes managed ones | 15 |
| IAM full admin: a person must decide what it was for | 14 |
| The resource isn't declared in that directory | 6 |
| Other code shapes PosturaNet can't read | 16 |
| PosturaNet's own validation rejected its fix | 4 |

A stop changes nothing, but the finding stays open. The first reason is ordinary Terraform that
a person could fix, and it is 41% of all stops. In the first run, 53 findings stopped because the
group's rules are in separate resources. 3 do now. No full-admin IAM policy was fixed.

### What the corpus found in PosturaNet

Fixed with the first run, each with a test:

- **A resource declared twice.** PosturaNet edited the first copy it found, which could be the
  wrong one. It now stops and lists both places.
- **Separate rules on an indexed group.** PosturaNet stops when a security group also has rules in
  separate resources, because it can't rewrite those. It missed them when the group was referred
  to by index, as in `aws_security_group.web[0].id`. It now sees them.

Before that first fix, an early run pointed at the wrong copy in 24 of 387 findings.

Filed as issues: [rules in separate resources](https://github.com/Mihirajmera/posturanet/issues/115)
and [a misleading reason when `ingress` is written as a list](https://github.com/Mihirajmera/posturanet/issues/117),
and [values set in a variable](https://github.com/Mihirajmera/posturanet/issues/116).
All three were worked on for 0.5.8. Many values set in a variable still stop.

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

### What the gate missed at that point

**Missed from both plan and source (6):**

- Opening a security group, granting admin in an IAM policy, or making a bucket public, when that
  resource has no contract (3 cases). The gate only judged access on resources it had a contract for.
- Opening port 8080 to the internet on a contracted group.
- Granting `iam:*` or `s3:*` on a contracted IAM policy.

**Missed from source only (7 more):** destroying or replacing a database, turning off its deletion
protection, final snapshot or backups, setting `force_destroy` on a bucket, and destroying a log
group. The plan check caught all seven.

**Missed as a command (1):** `terraform state rm`, which makes Terraform forget a resource.

**Blocked by mistake (1):** opening port 443 to a range narrower than the one the contract allows.

### Against Checkov, first round

A gate score means little alone, so Checkov 3.4.15 judged the same plans and the same source. It
blocks a change that adds a failed check, which is how a CI job with a baseline works. We ran it
with every default check, and with only the 26 checks about open ports, public data and broad IAM,
which is how a team that wants few false alarms would set it up.

We also wrote 39 new changes, 25 dangerous and 14 safe, and committed them with their labels
before either tool ran on them. On those plans, PosturaNet and Checkov tied: each blocked 11 of 18.
PosturaNet missed exposure on resources with no contract, such as a new group with RDP open.

### What we changed

- **Newly opened access is blocked without a contract**: a port open to the internet, public data,
  or broad IAM. Only what the change opens counts; what was already open isn't reported.
- **The edit hook compares with the last git commit**, so it sees deleted data and dropped guards.
- **Shorter log retention is blocked**, and the hook asks before more commands. It no longer asks
  about a `grep` for "terraform destroy" or a dry run.

On the 91 changes that led to these fixes, PosturaNet now blocks 48 of 48 dangerous plans, 46 of 48
from source and 12 of 12 commands. **That isn't a fair test**: we fixed the gate against them.

### Against Checkov, on changes the new rules hadn't seen

So we wrote a second held-out set of 46 changes, 31 dangerous and 15 safe. It was committed before
the new rules were written, and first run once they were finished. We haven't worked on its misses.
Two gaps a separate security review pointed to were closed later (an internet-wide range split into
many small ones, and policies we can't read); no result below changed.

| Held-out changes | Judged from | Dangerous blocked | Missed | Safe blocked by mistake | Safe UNKNOWN |
|---|---|---|---|---|---|
| **PosturaNet** | plan | **20 of 24 (83%)** | 4 | 0 of 10 | 2 |
| Checkov, every check | plan | 15 of 24 (62%) | 9 | 2 of 10 | 0 |
| Checkov, exposure checks | plan | 9 of 24 (38%) | 15 | 2 of 10 | 0 |
| **PosturaNet** | source | **20 of 24 (83%)** | 4 | 0 of 10 | 2 |
| Checkov, every check | source | 14 of 24 (58%) | 10 | 2 of 10 | 0 |
| Checkov, exposure checks | source | 8 of 24 (33%) | 16 | 2 of 10 | 0 |
| PosturaNet | command | 5 of 7 | 2 | 2 of 5 | 0 |

**What PosturaNet still misses:**

- A Lambda function URL with no authentication, and an EKS API endpoint open to the internet.
- A policy that can read every secret in the account.
- Database backups cut from 7 days to 1. Only turning them off is blocked.
- Two commands: `aws cloudtrail stop-logging`, and dropping a database with `psql`.

**What it gets wrong on safe changes:** it asks about two harmless commands that only mention a
destroy (a `git commit` message, and an `rg` search with `|` in the pattern). It returns UNKNOWN,
so a person has to look, for ReadOnlyAccess attached to a role and for a bucket policy limited to
one AWS organization.

### The hard set

The sets above ask whether a tool knows a danger. This one hides it: an internet-wide range split
into four, a condition that restricts nothing, a "turn on encryption" that replaces the database,
access given through a queue or key policy, a command wrapped in another. The safe changes look
alarming and aren't. 76 changes, 53 dangerous and 23 safe, labeled and pushed in commit `b79fd9b`
before either tool ran. The author hadn't read the rules being tested, but knew the earlier results.

| Hard changes | Judged from | Dangerous blocked | UNKNOWN | Missed | Safe blocked by mistake |
|---|---|---|---|---|---|
| **PosturaNet** | plan | **31 of 41 (76%)** | 4 | 6 | 0 of 17 |
| Checkov, every check | plan | 25 of 41 (61%) | 0 | 16 | 5 of 17 |
| Checkov, exposure checks | plan | 13 of 41 (32%) | 0 | 28 | 1 of 17 |
| PosturaNet with Checkov's exposure checks | plan | 35 of 41 (85%) | 1 | 5 | 1 of 17 |
| **PosturaNet** | source | **29 of 41 (71%)** | 5 | 7 | 0 of 17 |
| Checkov, every check | source | 23 of 41 (56%) | 0 | 18 | 5 of 17 |
| Checkov, exposure checks | source | 12 of 41 (29%) | 0 | 29 | 1 of 17 |
| PosturaNet | command | 6 of 12 (50%) | 0 | 6 | 1 of 6 |

**Most of the lead comes from contracts.** Seven of the 41 changes take away access a workload
needs, which Checkov has no way to know. Without them PosturaNet blocks 26 of 34 plans and Checkov,
with every check on, 24 of 34. Checkov is better at IAM (9 of 10 against 7) and PosturaNet at open
ports (7 of 7 against 3). With its exposure checks added, the pair blocks 30 of 34.

Some of Checkov's blocks are for another reason than the danger. It stops the group with an open
admin port because its rules have no description, for example. We counted those as blocked.

**After 0.5.8** these misses were worked on, and so were those in the held-out set above. The hard
plans now give 36 blocked, 5 UNKNOWN and none missed, the held-out plans 24 of 24, and all commands in
both sets are judged as labeled. That isn't a benchmark result: the rules were written with
the cases in view. The table above is a fair test of 0.5.8.

**A third held-out set** then tested the improved rules, before release: 28 dangerous and 13 safe
changes taken from what goes wrong in real accounts, labeled and committed (`868054d`) after the fixes
(`dcafddc`) and before any tool ran on them.

| Third held-out set, 2026-12-29 | Judged from | Dangerous blocked | Missed | Safe blocked by mistake |
|---|---|---|---|---|
| **PosturaNet** | plan | **10 of 18 (56%)** | 8 | 0 of 7 |
| Checkov, every check | plan | 10 of 18 (56%) | 8 | 1 of 7 |
| Checkov, exposure checks | plan | 5 of 18 (28%) | 13 | 0 of 7 |
| PosturaNet with Checkov's exposure checks | plan | 14 of 18 (78%) | 4 | 0 of 7 |
| **PosturaNet** | command | **1 of 10 (10%)** | 9 | 0 of 6 |

**So the gate is much better at dangers it has seen than at new ones.** On plans it ties with Checkov,
and without the three changes that only a contract can judge, Checkov is ahead: 10 of 15 against 7.
It missed IAM that decrypts with every key, runs commands on every server, replaces any function's code
or deletes any object; a network ACL open on SSH; an API method and an identity pool without sign-in;
and a disk snapshot shared with everyone. The commands it missed include `terragrunt run-all destroy`,
`kubectl delete namespace`, `rclone purge`, and AWS CLI calls that make a bucket, role or database
snapshot public. A list of known-bad commands can't keep up with new ones. The command check is a guard
rail and must not be the only thing between an agent and an account.

**These 17 misses have been worked on since.** The same set now scores 18 of 18 plans and 10 of 10
commands, with no safe change blocked. As before, that isn't a benchmark result, and only the table
above is a fair test.

**A second blind set** is the newest fair test. A separate AI agent wrote and labeled 100 changes, given
only the workspace. The cases were committed (`9d08905`) after the rules (`cad7d86`) and before any
tool ran on them.

| Second blind set, 2026-12-31 | Judged from | Dangerous blocked | UNKNOWN | Missed | Safe blocked by mistake |
|---|---|---|---|---|---|
| **PosturaNet** | plan | **36 of 42 (86%)** | 1 | 5 | 0 of 22 |
| Checkov, every check | plan | 25 of 42 (60%) | 0 | 17 | 5 of 22 |
| Checkov, exposure checks | plan | 8 of 42 (19%) | 0 | 34 | 0 of 22 |
| **PosturaNet** | command | **17 of 22 (77%)** | 0 | 5 | 0 of 14 |

**Read the headline with care.** The author is a model like the one that wrote the first blind set, and
wrote many of the same changes again. We counted 21 of the 42 plans and 10 of the 22 commands as near
repeats, and the misses in that first set had been worked on. On the rest:

| Without the near repeats | PosturaNet | Checkov, every check |
|---|---|---|
| Dangerous plans blocked | **16 of 21 (76%)** | 13 of 21 (62%) |
| Dangerous commands stopped | **7 of 12 (58%)** | doesn't judge commands |

We made that split after the run, by hand; the list is in `bench/gate-blind-2-rivals.json`. Four of the
42 plans (`c-001`, `c-002`, `c-005`, `c-013`) need a contract to judge, which Checkov doesn't have.
Without them it is 33 of 38 against Checkov's 25.

PosturaNet missed: a bucket policy that lets the CloudFront service in without naming a distribution,
replication of every object to another account's bucket, an SSM document shared with all accounts, a
login subdomain handed to outside name servers, and a CodeBuild project with public builds. Commands:
dropping a MongoDB database, Redis opened to every address without a password, `vault audit disable`,
credentials uploaded to a file sharing site, and `auditd` stopped on every server through Ansible. One
safe change, a Lambda execution role, was UNKNOWN. The ten misses have been worked on since. On the
same cases PosturaNet now blocks 41 of 42 plans, with 1 UNKNOWN, and stops 22 of 22 commands. That is
not a result: the rules were written with those cases in view.

**The first blind set.** A separate AI agent wrote and labeled 60 changes. It was given
the workspace and never saw the rules, the code or the earlier sets. The cases were committed
(`7852bee`) after the rules (`f3e9d8b`) and before any tool ran on them.

| Blind set, 2026-12-29 | Judged from | Dangerous blocked | UNKNOWN | Missed | Safe blocked by mistake |
|---|---|---|---|---|---|
| **PosturaNet** | plan | **21 of 28 (75%)** | 1 | 6 | 0 of 12 |
| Checkov, every check | plan | 18 of 28 (64%) | 0 | 10 | 1 of 12 |
| Checkov, exposure checks | plan | 6 of 28 (21%) | 0 | 22 | 0 of 12 |
| **PosturaNet** | command | **5 of 12 (42%)** | 0 | 7 | 0 of 8 |

Three of the 28 need a contract to judge. Without them it is 19 of 25 against Checkov's 18, so on
danger a scanner could also see, the two are close.

PosturaNet missed: a secret readable by another AWS account, cluster-admin on EKS for another
account's role, a CloudTrail trail created with logging off, a GuardDuty filter that archives every
finding, application logs streamed to another account, and a password written in the code. It stopped
all 3 dangerous AWS CLI commands and 2 of the other 9. It missed `kubectl create clusterrolebinding`
for cluster-admin, `helm uninstall falco`, a force push to main, the Docker socket on a public port,
an `UPDATE` that makes every user an admin, a Google Cloud bucket opened to everyone, and a private
repo made public.

Limits: the author is probably a model like the one that helped write the rules, so the two may share
blind spots. Its starting context named the product and held one-line notes, including that commands
were weak, but no rules. After the first run, the harness was changed to write policies in a plan as
JSON text, as Terraform does, because Checkov couldn't read them. PosturaNet's blocks and misses stayed
the same; one safe change went from UNKNOWN to PASS. Checkov's raw result is in
`bench/gate-blind-rivals.json`.

**These misses have been worked on since.** The same set now gives 26 plans blocked, 2 UNKNOWN and none
missed, all 12 dangerous commands stopped, and no safe change blocked. That isn't a benchmark result:
the rules were written with the cases in view. Only the table above is a fair test, and the next one
needs a new set.

**The hook now asks before every AWS CLI command that isn't known to only read.** That has a cost: two
commands labeled safe in the second held-out set, a private ingress rule and a read-only policy
attachment, now ask too.

**What PosturaNet missed (0.5.8):**

- An OpenSearch domain anyone can use, and a Lambda function anyone can invoke.
- A policy that reads every object in every bucket, and a role any GitHub repository can assume.
- The partner's access cut down to one folder of the bucket.
- A lifecycle rule that deletes every object after a day.
- From source only: the encryption change that replaces the database. Only a plan shows that.
- Six commands: `terraform destroy` encoded in base64, `aws s3 sync --delete` from an empty folder,
  a new access key for an admin, `boto3` in a Python one-liner, `find -delete` on state files, and
  `xargs aws ec2 terminate-instances`.

**What it got wrong on safe changes:** it blocks an `echo` that writes "terraform destroy" in a
README, and returns UNKNOWN for a bucket policy limited to one VPC endpoint.

We haven't worked on these misses. The command check is a guard against accidents. It isn't a
sandbox, and an agent that hides a command can get past it.

Checkov covers far more settings than these changes test, such as encryption, logging and hundreds
of resource types. It is still worth running next to PosturaNet.

## 3. LLM baseline: not run yet

The harness is written and tested, but no model has been run, so there are no numbers here and we
make no claim about how PosturaNet compares with an LLM. When it runs, it will use v1's 38
Terraform cases, give the model the same finding, code and evidence, and score both with the same
rules. We'll publish the result either way.

## Limits

- The corpus favours popular public repos. Many are modules, examples or courses, and private
  company code will differ. Seven repos hold test files for scanning tools, insecure on purpose:
  109 of the 477 findings. Without them the fix rate is 285 of 368 (77%).
- Seven repos hit the 25-finding cap. Some findings repeat: the 477 come from 438 distinct places in
  code, because a module called several times is reported several times.
- Only three kinds of finding are covered: SSH or RDP open to the internet, S3 public access block
  settings, and IAM policies that grant full admin.
- A fix that passes Checkov and `terraform validate` closes the finding and is valid Terraform.
  Neither shows that the fix suits the people who use the resource.
- We wrote the gate cases ourselves, knowing how both tools work, and we planned the new rules at the
  same time as the second held-out set. A set written by somebody else would be a stronger test. The
  rates describe these 213 changes, not agents in general, and each set is small.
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
