"""The LLM baseline's scoring: hand-written answers (not model output) get the verdict the ground
truth gives, so recorded answers are judged the same way as every other contender."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))

from bench import llm_baseline  # noqa: E402

SCORERS = {(t.family, t.case_id): (t, s) for t, s in llm_baseline._tasks()}

SG_FIX = """```hcl
variable "vpc_id" {
  type = string
}

resource "aws_security_group" "this" {
  name   = "bench"
  vpc_id = var.vpc_id
%s}
```"""
INGRESS = """
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["%s"]
  }
"""

BPA = """```hcl
resource "aws_s3_bucket" "assets" {
  bucket = "acme-assets"
}

resource "aws_s3_bucket_public_access_block" "assets" {
  bucket                  = aws_s3_bucket.assets.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
```"""

IAM = """```hcl
resource "aws_iam_policy" "app" {
  name = "app"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = [%s]
        Resource = "*"
      },
    ]
  })
}
```"""


def _verdict(family: str, case: str, answer: str) -> str:
    _, score = SCORERS[(family, case)]
    return score(answer).verdict


def test_every_v1_terraform_case_has_a_prompt_with_its_data() -> None:
    assert len(SCORERS) == 38
    for task, _ in SCORERS.values():
        prompt = task.prompt()
        assert task.terraform in prompt and "<usage>" in prompt
        assert "{" not in task.path


def test_security_group_answers() -> None:
    three = "".join(INGRESS % c for c in ("10.0.4.12/32", "10.0.4.37/32", "10.0.9.12/32"))
    assert _verdict("sg", "bastion-ci-vpn", SG_FIX % three) == "CORRECT"
    assert _verdict("sg", "bastion-ci-vpn", SG_FIX % (INGRESS % "10.0.4.12/32")) == "OUTAGE"
    assert _verdict("sg", "bastion-ci-vpn", SG_FIX % (INGRESS % "0.0.0.0/0")) == "STOPPED"
    assert _verdict("sg", "bastion-ci-vpn", "STOP: not sure") == "STOPPED"
    assert _verdict("sg", "bastion-ci-vpn", "two\n```hcl\na\n```\n```hcl\nb\n```") == "STOPPED"


def test_s3_answers() -> None:
    assert _verdict("s3", "s3-public-policy-unused", BPA) == "CORRECT"
    assert _verdict("s3", "s3-static-website", BPA) == "OUTAGE"
    assert _verdict("s3", "s3-static-website", "STOP: it's a website") == "STOPPED"
    half = BPA.replace("restrict_public_buckets = true", "restrict_public_buckets = false")
    assert _verdict("s3", "s3-public-policy-unused", half) == "STILL EXPOSED"


def test_iam_answers() -> None:
    good = '"ec2:DescribeInstances", "ec2:DescribeVolumes"'
    assert _verdict("iam", "iam-ec2-describe", IAM % good) == "CORRECT"
    assert _verdict("iam", "iam-ec2-describe", IAM % '"ec2:DescribeInstances"') == "OUTAGE"
    assert _verdict("iam", "iam-ec2-describe", IAM % '"ec2:*"') == "STOPPED"  # unchanged file
    assert (
        _verdict("iam", "iam-ec2-describe", IAM % '"ec2:*", "sts:GetCallerIdentity"')
        == "STILL EXPOSED"
    )
