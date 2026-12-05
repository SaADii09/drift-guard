# DriftGuard benchmark fixture (TerraGoat-equivalent).
#
# Vulnerability: RDP (3389/tcp) open to the entire internet.
# Intended rule: DG004. Expected finding: DG004 x1.

resource "aws_security_group" "rdp_world" {
  name        = "driftguard-rdp-world"
  description = "RDP open to the world (benchmark fixture)"

  ingress {
    description = "RDP from anywhere"
    from_port   = 3389
    to_port     = 3389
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