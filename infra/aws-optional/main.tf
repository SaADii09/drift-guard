provider "aws" {
  region = var.aws_region

  default_tags {
    tags = local.common_tags
  }
}

locals {
  common_tags = {
    Project     = var.app_name
    Environment = var.environment
    Component   = "driftguard-optional-aws"
    ManagedBy   = "terraform"
  }

  # Optional upgrades only: each variable is injected into the container only
  # when it is set, so a bare `terraform apply` with no -var flags boots the
  # scanner with exactly the same environment it has locally (no env vars at
  # all). Mirrors the zero-cost-first contract in .env.example and render.yaml.
  optional_environment = merge(
    var.database_url != "" ? { DATABASE_URL = var.database_url } : {},
    var.upstash_redis_rest_url != "" ? { UPSTASH_REDIS_REST_URL = var.upstash_redis_rest_url } : {},
    var.upstash_redis_rest_token != "" ? { UPSTASH_REDIS_REST_TOKEN = var.upstash_redis_rest_token } : {},
    var.osv_api_url != "" ? { OSV_API_URL = var.osv_api_url } : {},
    var.epss_api_url != "" ? { EPSS_API_URL = var.epss_api_url } : {},
  )
}