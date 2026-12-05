# Optional self-hosted DriftGuard scanner on AWS App Runner.
#
# Why App Runner (and not ECS/Fargate or EC2):
#   * No VPC, cluster, task definition, load balancer, or security groups to
#     own — a service, an ECR image, and a health check is the whole surface.
#   * Billed per instance-hour, so the cheapest configuration (0.25 vCPU /
#     0.5 GB) costs cents-per-day while idle and nothing when the service is
#     paused. Confirm current rates on the App Runner pricing page — this is the
#     *cheapest AWS* path, not a free one; the free-first stack in render.yaml is
#     the default.
#   * HTTP health checks match the scanner's existing `/health` endpoint.
#
# PREREQUISITE (code change, outside this directory's scope): the scanner binds
# 127.0.0.1 today — services/scanner-rs/src/main.rs:112 builds its listener with
# SocketAddr::from(([127, 0, 0, 1], port)). A container runtime such as App
# Runner can only health-check and reach a listener bound to 0.0.0.0, so this
# service starts passing its health check once that one line binds the
# all-interfaces address (or a --host flag / DRIFTGUARD_HOST override is added
# next to DRIFTGUARD_PORT).

# Service role that lets App Runner pull the private ECR image.
resource "aws_iam_role" "apprunner_ecr_access" {
  name = "${var.app_name}-${var.environment}-apprunner-ecr"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Service = "build.apprunner.amazonaws.com"
        }
        Action = "sts:AssumeRole"
      },
    ]
  })
}

resource "aws_iam_role_policy_attachment" "apprunner_ecr_access" {
  role       = aws_iam_role.apprunner_ecr_access.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSAppRunnerServicePolicyForECRAccess"
}

resource "aws_apprunner_service" "scanner" {
  service_name = "${var.app_name}-${var.environment}"

  source_configuration {
    authentication_configuration {
      access_role_arn = aws_iam_role.apprunner_ecr_access.arn
    }

    auto_deployments_enabled = var.auto_deploy

    image_repository {
      image_configuration {
        port                          = var.container_port
        runtime_environment_variables = local.optional_environment
      }

      image_identifier      = var.container_image
      image_repository_type = "ECR"
    }
  }

  health_check_configuration {
    path     = "/health"
    protocol = "HTTP"
  }

  instance_configuration {
    cpu    = var.cpu
    memory = var.memory
  }
}