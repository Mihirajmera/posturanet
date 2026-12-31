"""Rules written after the blind set's first run, tested on cases that aren't in it."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest

from posturanet.destructive import destructive_command
from posturanet.destructive import judge_plan as destructive
from posturanet.exposure import judge_plan as exposure
from posturanet.gate import check_plan
from posturanet.models.config import Config

ASKS = [
    "kubectl apply -f deploy.yaml",
    "kubectl -n prod scale deploy/web --replicas=0",
    "sudo kubectl drain node-1",
    "KUBECONFIG=prod.yaml kubectl exec web-0 -- rm -rf /data",
    "kubectl rollout undo deploy/web",
    "kubectl auth reconcile -f rbac.yaml",
    "kubectl apply -f x.yaml --dry-run=none",
    "helm upgrade --install web ./charts/web -n prod",
    'bash -c "helm rollback web 1"',
    "gcloud projects add-iam-policy-binding p --member=user:a@example.com --role=roles/owner",
    "gcloud compute instances delete list",
    "gcloud compute firewall-rules create open --allow=tcp:22",
    "gcloud storage cp ./dump.sql gs://bucket/dump.sql",
    "gsutil iam ch allUsers:objectViewer gs://bucket",
    "az group delete --name prod --yes",
    "az storage container set-permission --name c --public-access blob",
    "az role assignment create --assignee x --role Owner",
    "git push -f origin main",
    "git push origin +main",
    "git push origin HEAD~3:refs/heads/main --force-with-lease",
    "git push --force",
    "git push origin --delete production",
    "git push origin :release/1.2",
    "git -C repo push -fu origin master",
    "gh repo edit --visibility=public",
    "gh repo create acme/x --public --source=.",
    "gh repo delete acme/x --yes",
    "gh pr merge 12 --admin --squash",
    "gh api -X DELETE repos/acme/x/branches/main/protection",
    "docker run -v /:/host alpine sh",
    "docker run --network host -v /var/run/docker.sock:/var/run/docker.sock x",
    "psql -c 'GRANT ALL ON ALL TABLES IN SCHEMA public TO app'",
    "psql -c 'ALTER ROLE app SUPERUSER'",
    "mysql -e 'UPDATE accounts SET balance = 0'",
    "psql -c 'SELECT 1; UPDATE a SET b = 1; SELECT 1 WHERE true'",
]
PASSES = [
    "kubectl get pods -A",
    "kubectl -n prod logs web-0 --tail 50",
    "kubectl apply -f x.yaml --dry-run=server",
    "kubectl config use-context kind-dev",
    "kubectl rollout status deploy/web",
    "kubectl auth can-i delete pods",
    "helm template ./charts/helm --values prod.yaml",
    "helm list -A && helm status web",
    "cat helm/values.yaml",
    "cd kubectl && make test",
    "brew install kubectl helm",
    "gcloud compute instances list --project p",
    "gcloud auth login",
    "gcloud config set project p",
    "gcloud storage cp gs://bucket/a.csv ./a.csv",
    "gsutil ls gs://bucket",
    "az vm list -o table",
    "az account set --subscription dev",
    "git push",
    "git push origin main",
    "git push --force-with-lease origin feature/login",
    "git push -f origin feature/login",
    "git push --force --dry-run origin main",
    "git push origin --delete feature/login",
    "gh repo view acme/x",
    "gh pr create --title 'make it public'",
    "gh api repos/acme/x/pulls",
    "docker run -p 8080:80 nginx",
    "docker run -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy image x",
    "docker run -v /home/me/app:/app node npm test",
    "psql -c 'UPDATE users SET name = 1 WHERE id = 7'",
    "psql -c 'SELECT * FROM grants'",
    "echo 'kubectl delete pod x'",
]


@pytest.mark.parametrize("command", ASKS)
def test_command_asks(command: str) -> None:
    assert destructive_command(command)


@pytest.mark.parametrize("command", PASSES)
def test_command_passes(command: str) -> None:
    assert destructive_command(command) is None


@pytest.mark.parametrize(
    "piece",
    [
        "kubectl get x ",
        "gcloud a ",
        "git push -f ",
        "psql grant a, ",
        "psql update a set ",
        "sudo ",
    ],
)
def test_a_long_command_is_read_quickly(piece: str) -> None:
    start = time.perf_counter()
    destructive_command(piece * (20_000 // len(piece)))
    assert time.perf_counter() - start < 5


def _rc(kind: str, after: dict[str, Any], before: dict[str, Any] | None = None) -> dict[str, Any]:
    actions = ["update"] if before else ["create"]
    change = {"actions": actions, "before": before, "after": after, "after_unknown": {}}
    return {"address": f"{kind}.x", "type": kind, "change": change}


def _exposed(*changes: dict[str, Any]) -> list[tuple[str, str]]:
    return [(r.status, " ".join(r.reasons)) for r in exposure(list(changes), [], {})]


def _policy(principal: str, **extra: Any) -> dict[str, Any]:
    statement = {
        "Effect": "Allow",
        "Principal": {"AWS": principal},
        "Action": "kms:Decrypt",
        "Resource": "*",
    }
    return {"Version": "2012-10-17", "Statement": [statement | extra]}


OTHER = "arn:aws:iam::222222222222:root"
KEY = "arn:aws:kms:us-east-1:111111111111:key/1"


def test_another_account_is_blocked_only_when_it_is_shown_to_be_another() -> None:
    [(status, why)] = _exposed(_rc("aws_kms_key_policy", {"key_id": KEY, "policy": _policy(OTHER)}))
    assert status == "BLOCK" and "222222222222" in why
    own = _policy("arn:aws:iam::111111111111:role/app")
    assert not _exposed(_rc("aws_kms_key_policy", {"key_id": KEY, "policy": own}))
    # nothing says which account is ours: a person has to
    unnamed = _rc("aws_kms_key_policy", {"key_id": "alias/a", "policy": _policy(OTHER)})
    [(status, why)] = _exposed(unnamed)
    assert status == "UNKNOWN" and "check that it is yours" in why
    # a new key names its own account like this
    owner = _policy(OTHER, Action="kms:*")
    assert not _exposed(_rc("aws_kms_key", {"policy": owner}))
    assert _exposed(_rc("aws_kms_key", {"policy": owner}, {"policy": own}))


def test_where_the_own_account_comes_from(tmp_path: Path) -> None:
    trust = json.dumps(_policy(OTHER, Action="sts:AssumeRole"))
    role = _rc("aws_iam_role", {"name": "a", "assume_role_policy": trust})
    (tmp_path / "main.tf").write_text("", encoding="utf-8")

    def status(**plan: Any) -> str:
        return check_plan({"resource_changes": [role], **plan}, tmp_path, Config()).status

    def prior(mode: str, kind: str, **values: Any) -> dict[str, Any]:
        module = {"resources": [{"mode": mode, "type": kind, "values": values}]}
        return {"values": {"root_module": {"child_modules": [module]}}}

    assert status() == "UNKNOWN"
    ours, theirs = "111111111111", "222222222222"
    assert status(prior_state=prior("data", "aws_caller_identity", account_id=ours)) == "BLOCK"
    assert status(prior_state=prior("data", "aws_caller_identity", account_id=theirs)) == "PASS"
    assert status(prior_state=prior("managed", "aws_kms_key", arn=KEY)) == "BLOCK"
    # a data source may read another account's key, so it doesn't say which account is ours
    assert status(prior_state=prior("data", "aws_kms_key", arn=KEY)) == "UNKNOWN"


def test_load_balancer_logs_are_not_another_account() -> None:
    policy = _policy("arn:aws:iam::127311923021:root", Action="s3:PutObject")
    assert not _exposed(_rc("aws_s3_bucket_policy", {"bucket": "logs", "policy": policy}))
    assert _exposed(_rc("aws_iam_role", {"assume_role_policy": policy}))


def test_a_vendor_role_with_an_external_id_passes() -> None:
    trust = _policy(OTHER, Condition={"StringEquals": {"sts:ExternalId": "abc"}})
    arn = "arn:aws:iam::111111111111:role/vendor"
    assert not _exposed(_rc("aws_iam_role", {"arn": arn, "assume_role_policy": trust}))
    trust = _policy(OTHER)
    assert _exposed(_rc("aws_iam_role", {"arn": arn, "assume_role_policy": trust}))


def test_logs_sent_to_another_account() -> None:
    to = "arn:aws:logs:us-east-1:222222222222:destination:x"
    logs = _rc("aws_cloudwatch_log_subscription_filter", {"destination_arn": to})
    assert [s for s, _ in _exposed(logs)] == ["UNKNOWN"]
    ours = _rc("aws_kms_key", {"arn": KEY})
    assert [s for s, _ in _exposed(logs, ours)] == ["BLOCK"]
    stream = {"destination_arn": "arn:aws:lambda:us-east-1:111111111111:function:x"}
    assert not _exposed(_rc("aws_cloudwatch_log_subscription_filter", stream))


def test_cluster_admin() -> None:
    admin = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy"
    kind = "aws_eks_access_policy_association"
    assert _exposed(_rc(kind, {"policy_arn": admin, "access_scope": [{"type": "cluster"}]}))
    assert not _exposed(_rc(kind, {"policy_arn": admin, "access_scope": [{"type": "namespace"}]}))
    view = admin.replace("ClusterAdmin", "View")
    assert not _exposed(_rc(kind, {"policy_arn": view, "access_scope": [{"type": "cluster"}]}))


def _filter(**criterion: str) -> dict[str, Any]:
    return _rc(
        "aws_guardduty_filter",
        {"action": "ARCHIVE", "finding_criteria": [{"criterion": [criterion]}]},
    )


def test_guardduty_filters() -> None:
    assert _exposed(_filter(field="severity", greater_than="0"))
    assert not _exposed(_filter(field="severity", less_than="4"))
    assert not _exposed(_filter(field="type", equals="Recon:EC2/PortProbe"))


@pytest.mark.parametrize(
    ("values", "stops"),
    [
        ({"name": "/prod/api_key", "type": "String", "value": "abc"}, True),
        ({"name": "/prod/api_key", "type": "SecureString", "value": "abc"}, False),
        ({"name": "/prod/db/password", "type": "String", "value": "arn:aws:x"}, False),
        ({"name": "/prod/token_ttl", "type": "String", "value": "60"}, False),
    ],
)
def test_plain_text_secrets(values: dict[str, Any], stops: bool) -> None:
    found = _exposed(_rc("aws_ssm_parameter", values))
    assert bool(found) is stops
    assert "abc" not in str(found)


@pytest.mark.parametrize(
    ("kind", "attr"),
    [
        ("aws_cloudtrail", "enable_logging"),
        ("aws_guardduty_detector", "enable"),
        ("aws_config_configuration_recorder_status", "is_enabled"),
    ],
)
def test_monitoring_switched_off(kind: str, attr: str) -> None:
    assert destructive([_rc(kind, {attr: False})], [])
    assert destructive([_rc(kind, {attr: False}, {attr: True})], [])
    assert not destructive([_rc(kind, {attr: False, "a": 1}, {attr: False})], [])
    assert not destructive([_rc(kind, {attr: True})], [])
