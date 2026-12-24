# Real-traffic replay

What does PosturaNet's security-group fix do with real internet attack traffic? This replays 40
days of it, captured on eight open cloud servers, and counts two things: legitimate sources the
fix blocks, and attackers it still lets in. Results, misses included: [RESULTS.md](RESULTS.md).

## What is real and what isn't

| Part | Real? |
|---|---|
| Attack traffic | **Real.** Hornet 40: every inbound TCP flow to eight internet-facing servers, 23 April to 2 June 2021 |
| Legitimate users | **Synthetic.** A honeypot has none, and the authors removed their own admin traffic. We chose the addresses (RFC 1918 / RFC 5737), schedules and session sizes |
| PosturaNet | The real pipeline in check mode: evidence, contract, Z3 fix, validation |
| Terraform and AWS | **Not real.** A Terraform test double, no AWS account, nothing applied |

Each case is one security group with one port open to `0.0.0.0/0`: 24 high-risk ports from Security
Hub EC2.19, plus port 902, times eight servers. Each case runs twice: with five regular users, and
with two more that are hard to tell from scanners.

## How to read the results

- **The regular users are easy to recognize.** PosturaNet keeps an internet source if it comes
  back on enough days and averages at least 2,000 bytes per flow. Our regular users send 8 to 120
  KB per flow, so the score says the attackers fail that test, not that every real user passes it.
- **Nothing listened on the 24 EC2.19 ports,** so attackers there never got past the handshake
  and their flows are small. Port 902 ran a live SSH server and is the more realistic case, but it
  is only eight cases.
- **The harder users are blocked every time.** An uptime check that sends tiny flows from the
  internet, and a contractor who connects once a month, both look like scanners. PosturaNet leaves
  them out of the fix and records each one in the contract's `not_kept` list with the reason. A
  reviewer who knows them has to move them to `must_allow` before merging.
- Sizes are Argus `TotBytes`, which counts both directions. A VPC flow log record counts one, so
  attackers look slightly larger here than they would on AWS.
- The data is from 2021 and one hosting provider. Attack traffic changes.

## Run it

The dataset isn't in this repo. Download it (83 MB, 480 MB extracted) and check it:

```bash
curl -fLO https://mcfp.felk.cvut.cz/publicDatasets/Hornet-40-Network-Dataset-of-Geographically-Placed-Honeypots/downloads/hornet40-netflow-v5.tar.gz
echo "ce23fcf0a657c606b002a5f1e7f1fabbde09ea7b3688014835cf1c9115400d52  hornet40-netflow-v5.tar.gz" | sha256sum -c
tar xzf hornet40-netflow-v5.tar.gz

pip install -e ".[dev]"
python -m replay.hornet40 --data hornet40-netflow-v5   # writes RESULTS.md and results.json
```

The checksum is of the file we downloaded on 2026-12-16; the authors don't publish one. A full run
takes about five minutes on eight cores. `--ports 22,902` runs a subset.

## Data and license

Valeros, Veronica (2021), "Hornet 40: Network Dataset of Geographically Placed Honeypots",
Mendeley Data, [doi:10.17632/tcfzkbpw46](https://doi.org/10.17632/tcfzkbpw46), licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Changes made here: flows are filtered to
inbound TCP on the chosen ports, summed per source and hour, and mixed with synthetic users. Only
counts are published. The authors don't endorse PosturaNet.
