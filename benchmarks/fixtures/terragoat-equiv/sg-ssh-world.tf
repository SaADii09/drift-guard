# DriftGuard benchmark fixture (TerraGoat-equivalent).
#
# Vulnerability: SSH (22/tcp) open to the entire internet.
# Intended rule: DG003. Expected finding: DG003 x1.
# The default all-traffic egress below is intentionally protocol "-1",
# which DG011 exempts (documented engine behavior), so this file must
# produce exactly one finding.

resource "aws_security_group" "ssh_world" {
  name        = "driftguard-ssh-world"
  description = "SSH open to the world (benchmark fixture)"

  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "default all-traffic egress (DG011-exempt protocol)"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}