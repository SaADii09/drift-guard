# DriftGuard benchmark fixture — CLEAN (true negative, no findings).
#
# A security group restricted to an internal CIDR for both ingress and
# egress: no open CIDR, so DG003/DG004/DG011 must not fire.

resource "aws_security_group" "restricted" {
  name        = "driftguard-restricted"
  description = "Internal-only security group (benchmark fixture)"

  ingress {
    description = "HTTPS from the corporate network"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }

  egress {
    description = "HTTPS to the corporate network"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}