# DriftGuard benchmark fixture — CLEAN (true negative, no findings).
#
# A private bucket with server-side encryption configured: neither DG001
# (private ACL) nor DG017 (SSE configuration present) may fire.

resource "aws_s3_bucket" "private_assets" {
  bucket = "driftguard-private-assets"
  acl    = "private"

  server_side_encryption_configuration {
    rule {
      apply_server_side_encryption_by_default {
        sse_algorithm = "AES256"
      }
    }
  }

  tags = {
    Environment = "benchmark-clean"
  }
}