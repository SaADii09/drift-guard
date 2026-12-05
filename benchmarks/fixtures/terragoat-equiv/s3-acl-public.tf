# DriftGuard benchmark fixture (TerraGoat-equivalent).
#
# Vulnerability: a separate aws_s3_bucket_acl resource re-opens the bucket
# to the public internet even when the bucket itself looks private.
# Intended rule: DG010. Expected finding: DG010 x1.

resource "aws_s3_bucket_acl" "public_assets_acl" {
  bucket = "driftguard-public-assets"
  acl    = "public-read"
}