# Private image registry for the optional AWS path.
#
# Why ECR: App Runner can only pull from a registry it already has credentials
# for (ECR in the same account is the zero-extra-accounts case), and one slim
# Rust scanner image is a few hundred MB of storage — small enough that ECR
# storage is a rounding error next to the App Runner instance hours this stack
# mostly avoids. Verify the current ECR storage/free-tier figures on the AWS
# pricing page before relying on them; this directory is the optional path, never
# the default.

resource "aws_ecr_repository" "scanner" {
  name                 = "${var.app_name}-${var.environment}"
  image_tag_mutability = "MUTABLE"

  image_scanning_configuration {
    scan_on_push = true
  }
}

# Keep at most the 10 newest images so repeated pushes cannot grow storage.
resource "aws_ecr_lifecycle_policy" "scanner" {
  repository = aws_ecr_repository.scanner.name

  policy = jsonencode({
    rules = [
      {
        rulePriority = 1
        description  = "Expire all but the 10 most recent images"
        selection = {
          tagStatus   = "any"
          countType   = "imageCountMoreThan"
          countNumber = 10
        }
        action = {
          type = "expire"
        }
      },
    ]
  })
}