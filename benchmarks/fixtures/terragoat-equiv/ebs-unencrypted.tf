# DriftGuard benchmark fixture (TerraGoat-equivalent).
#
# Vulnerability: a standalone EBS volume without encryption at rest.
# Intended rule: DG008. Expected finding: DG008 x1.

resource "aws_ebs_volume" "unencrypted_data" {
  availability_zone = "us-east-1a"
  size              = 100
  type              = "gp3"

  tags = {
    Name      = "driftguard-unencrypted-data"
    Terragoat = "ebs-unencrypted"
  }
}