# DriftGuard benchmark fixture (TerraGoat-equivalent).
#
# Vulnerability: a public S3 bucket with no server-side encryption.
# Intended rules: DG001 (public-read ACL) + DG017 (no SSE configuration).
# Expected findings: DG001 x1, DG017 x1.

resource "aws_s3_bucket" "public_assets" {
  bucket = "driftguard-public-assets"
  acl    = "public-read"

  tags = {
    Environment = "benchmark"
    Terragoat   = "s3-public"
  }
}