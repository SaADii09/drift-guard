# DriftGuard benchmark fixture (TerraGoat-equivalent).
#
# Vulnerability: a database instance reachable from the internet with
# unencrypted storage.
# Intended rules: DG002 (publicly_accessible = true),
# DG009 (storage encryption not enabled), DG018 (publicly_accessible flag).
# Expected findings: DG002 x1, DG009 x1, DG018 x1.

resource "aws_db_instance" "public_db" {
  identifier           = "driftguard-public-db"
  engine               = "mysql"
  instance_class       = "db.t3.micro"
  allocated_storage    = 20
  username             = "admin"
  password             = "benchmark-not-a-real-password"
  publicly_accessible  = true
  skip_final_snapshot  = true
}