# DriftGuard benchmark fixture (TerraGoat-equivalent).
#
# Vulnerability: unrestricted TCP egress to 0.0.0.0/0.
# Intended rule: DG011. Expected finding: DG011 x1.
# (The protocol here is "tcp", not "-1", so DG011 fires; a "-1" all-traffic
# rule is the documented exemption and appears in the other SG fixtures.)

resource "aws_security_group" "open_egress" {
  name        = "driftguard-open-egress"
  description = "Unrestricted egress (benchmark fixture)"

  egress {
    description = "permissive egress to the internet"
    from_port   = 0
    to_port     = 65535
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}