data "aws_caller_identity" "current" {}

output "apprunner_service_url" {
  description = "Public HTTPS URL of the optional AWS-hosted scanner. Point the web app's SCANNER_API_URL at this value (HF Space variables or the Vercel project's env vars) to finish the wiring."
  value       = "https://${aws_apprunner_service.scanner.service_url}"
}

output "ecr_repository_url" {
  description = "ECR repository URL that container_image must reference. Retag and push the scanner image here before (or with) the apply."
  value       = aws_ecr_repository.scanner.repository_url
}

output "docker_push_example" {
  description = "Copy-paste commands that authenticate to ECR and push a locally built scanner image."
  value = join("\n", [
    "aws ecr get-login-password --region ${var.aws_region} | docker login --username AWS --password-stdin ${aws_ecr_repository.scanner.repository_url}",
    "docker build -t ${aws_ecr_repository.scanner.repository_url}:${var.image_tag} <your scanner build context>",
    "docker push ${aws_ecr_repository.scanner.repository_url}:${var.image_tag}",
  ])
}

output "aws_account_id" {
  description = "Account the optional AWS resources live in (handy when cross-checking IAM policies and ECR permissions)."
  value       = data.aws_caller_identity.current.account_id
}