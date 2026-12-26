"""Rewrite the bastion group's open SSH rule in one of the forms PosturaNet fixes (smoke.sh)."""

import re
import sys
from pathlib import Path

VARIABLE = """
variable "ssh_sources" {
  type    = list(string)
  default = ["0.0.0.0/0"]
}
"""
VPC_RULE = """
resource "aws_vpc_security_group_ingress_rule" "ssh" {
  security_group_id = aws_security_group.%s.id
  description       = "ssh"
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 22
  to_port           = 22
  ip_protocol       = "tcp"
}
"""
OLD_RULE = """
resource "aws_security_group_rule" "ssh" {
  type              = "ingress"
  security_group_id = aws_security_group.%s.id
  description       = "ssh"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = var.ssh_sources
}
"""

form, path = sys.argv[1], Path(sys.argv[2])
text = path.read_text(encoding="utf-8")
block = re.search(r"\n  ingress \{\n.*?\n  \}\n", text, re.DOTALL)
group = re.search(r'resource "aws_security_group" "(\w+)"', text)
assert block and group and '["0.0.0.0/0"]' in block.group(), "the sandbox's open rule moved"

if form == "variable":
    text = text.replace(block.group(), block.group().replace('["0.0.0.0/0"]', "var.ssh_sources"))
    text += VARIABLE
elif form in ("vpc-rule", "old-rule"):
    text = text.replace(block.group(), "\n")
    text += VPC_RULE % group[1] if form == "vpc-rule" else OLD_RULE % group[1] + VARIABLE
elif form != "inline":
    sys.exit(f"unknown form: {form}")
path.write_text(text, encoding="utf-8", newline="\n")
