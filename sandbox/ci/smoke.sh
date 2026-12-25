#!/usr/bin/env bash
# CI smoke test of the sandbox mechanics against moto, a local AWS mock (no AWS account, no cost):
#   terraform apply -> posturanet fix (a real terraform plan) -> apply the fix -> plan is clean and
#   the security group no longer allows 0.0.0.0/0.
# It proves the plumbing, not the evidence: moto has no real flow logs, so the flows are a fixture.
# The first argument is how the open rule is written: inline (default), variable, vpc-rule or
# old-rule (rewrite_rule.py).
# Needs: posturanet and boto3 on PATH, terraform, and `moto_server -p 5055` running with
# MOTO_IAM_LOAD_MANAGED_POLICIES=true.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -r "$here/.." "$work/sandbox"
cd "$work/sandbox"
cp ci/moto_override.tf .
python ci/rewrite_rule.py "${1:-inline}" modules/bastion/main.tf

export AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_DEFAULT_REGION=us-east-1
export AWS_ENDPOINT_URL=http://127.0.0.1:5055
export TF_IN_AUTOMATION=1
# PosturaNet inits its own copy of the repo; the cache saves a second provider download.
export TF_PLUGIN_CACHE_DIR="${TF_PLUGIN_CACHE_DIR:-$work/plugins}"
mkdir -p "$TF_PLUGIN_CACHE_DIR"
# A tfvars file, not TF_VAR_*: Python upper-cases environment names on Windows, so PosturaNet's
# own `terraform plan` would not see the variable there.
echo 'trusted_principal_arn = "arn:aws:iam::123456789012:user/ci"' >terraform.tfvars

curl -sSf -X POST "$AWS_ENDPOINT_URL/moto-api/reset" >/dev/null # start from an empty mock

echo "== terraform apply (moto)"
terraform init -input=false -no-color >/dev/null
terraform apply -auto-approve -input=false -no-color >/dev/null
sg=$(terraform output -raw security_group_id)
client=$(terraform state show -no-color 'aws_instance.client[0]' |
  awk '$1 == "private_ip" { gsub(/"/, "", $3); print $3 }')
echo "bastion group $sg, internal client $client"

echo "== flow-log fixture: the client daily, an office NAT on weekdays, 90 days"
python - "$client" >flows.json <<'PY'
import json, sys
from datetime import UTC, datetime, timedelta
end = datetime.now(UTC).replace(minute=0, second=0, microsecond=0)
start = end - timedelta(days=90)
rows = []
for d in range(90):
    day = start + timedelta(days=d)
    for src, hour, weekdays_only in ((sys.argv[1], 3, False), ("203.0.113.10", 14, True)):
        if weekdays_only and day.weekday() >= 5:
            continue
        rows.append({"srcAddr": src, "dstPort": "22", "protocol": "6", "n": "12",
                     "bytes": "48000", "hour": day.replace(hour=hour).strftime("%Y-%m-%d %H:00:00.000")})
print(json.dumps({"enis": ["eni-0c1c0c1c0c1c00001"],
                  "window": {"from": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
                             "to": end.strftime("%Y-%m-%dT%H:%M:%SZ")},
                  "missing_hours": [], "records": rows}))
PY

echo "== posturanet fix (check mode: evidence file, real terraform plan against moto)"
code=0
posturanet fix "$sg" --repo . --evidence-file flows.json --format json >run.json || code=$?

echo "== apply the proposed change (what merging the PR would do)"
python - "$code" <<'PY'
import json, pathlib, sys
run = json.loads(pathlib.Path("run.json").read_text(encoding="utf-8"))
if run["result"] != "VALIDATED" or sys.argv[1] != "0":
    sys.exit(f"expected VALIDATED with exit 0, got {run['result']} (exit {sys.argv[1]}): "
             f"{run.get('why') or run.get('result_detail')}")
diff = run["diff"]
print(diff["summary"])
for f in diff["files"]:
    pathlib.Path(f["path"]).write_bytes(f["new_content"].encode())  # keep its line endings
PY
terraform apply -auto-approve -input=false -no-color >/dev/null

echo "== after apply: plan is clean, and the group no longer allows the internet"
terraform plan -detailed-exitcode -input=false -no-color >/dev/null
python - "$sg" "$client" <<'PY'
import sys, boto3
sg, client = sys.argv[1], sys.argv[2]
perms = boto3.client("ec2").describe_security_groups(GroupIds=[sg])["SecurityGroups"][0]["IpPermissions"]
cidrs = {r["CidrIp"] for p in perms for r in p.get("IpRanges", [])}
print("ingress now:", sorted(cidrs))
assert "0.0.0.0/0" not in cidrs, "0.0.0.0/0 is still allowed"
assert any(client.startswith(c.split("/")[0].rsplit(".", 1)[0]) or c == f"{client}/32" for c in cidrs), \
    "the internal client lost access"
assert any(c.startswith("203.0.113.") for c in cidrs), "the office NAT lost access"
PY
echo "smoke test passed"
