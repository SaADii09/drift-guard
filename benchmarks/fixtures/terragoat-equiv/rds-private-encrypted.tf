# DriftGuard benchmark fixture — CLEAN (true negative, no findings).
#
# A private, encrypted database instance: DG002/DG018 (not publicly
# accessible) and DG009 (storage encryption enabled) must not fire.

resource "aws_db_instance" "private_db" {
  identifier          = "driftguard-private-db"
  engine              = "mysql"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  username            = "admin"
  publicly_accessible = false
  storage_encrypted   = true
}