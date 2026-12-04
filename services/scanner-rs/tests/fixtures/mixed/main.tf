# DriftGuard integration fixture: exactly one vulnerability per file —
# DG001 here (public-read ACL). server_side_encryption_configuration keeps
# DG017 quiet; the benign VPC/subnet resources plus the subnet_id reference
# give the blast-radius graph 3+ connected nodes. See policy.json (DG005)
# and Dockerfile (DG006).
resource "aws_s3_bucket" "b" {
  acl       = "public-read"
  subnet_id = "aws_subnet.net.id"

  server_side_encryption_configuration {
    rule {
      apply_server_side_encryption_by_default {
        sse_algorithm = "AES256"
      }
    }
  }
}

resource "aws_subnet" "net" {
  cidr_block = "10.0.1.0/24"
  vpc_id     = "aws_vpc.main.id"
}

resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}
