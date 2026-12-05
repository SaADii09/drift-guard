variable "aws_region" {
  description = "AWS region that hosts the optional DriftGuard stack. App Runner is not available in every region — check the App Runner region list before applying."
  type        = string
  default     = "us-east-1"
}

variable "app_name" {
  description = "Short lowercase name used to prefix every AWS resource this stack creates."
  type        = string
  default     = "driftguard"

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,22}[a-z0-9]$", var.app_name))
    error_message = "app_name must be 3-24 characters: lowercase letters, digits, or hyphens, starting and ending with a letter or digit."
  }
}

variable "environment" {
  description = "Deployment environment suffix appended to resource names (for example driftguard-prod)."
  type        = string
  default     = "prod"
}

variable "container_image" {
  description = "Full ECR image URI of the DriftGuard scanner service to deploy (for example 123456789012.dkr.ecr.us-east-1.amazonaws.com/driftguard-prod:latest). No registry credentials are needed because ecr.tf provisions the repository in the same account."
  type        = string
}

variable "image_tag" {
  description = "Image tag pulled from var.container_image. Kept as its own variable so the docker_push_example output can quote it."
  type        = string
  default     = "latest"
}

variable "auto_deploy" {
  description = "When true, App Runner redeploys the service whenever the ECR image in var.container_image changes. Left false by default so image pushes never restart a running scanner without a terraform apply."
  type        = bool
  default     = false
}

variable "container_port" {
  description = "TCP port the scanner container listens on. Matches the local default port 8190 from services/scanner-rs."
  type        = number
  default     = 8190
}

variable "cpu" {
  description = "App Runner instance CPU in vCPU-units (1024 = 1 vCPU). 256 (0.25 vCPU) is App Runner's smallest published configuration and the cheapest option that still runs the scanner."
  type        = string
  default     = "256"
}

variable "memory" {
  description = "App Runner instance memory in MiB. 512 is the smallest published configuration and pairs with a 0.25 vCPU instance."
  type        = string
  default     = "512"
}

variable "database_url" {
  description = "Optional Neon Postgres DSN. Leave blank (the default) to keep the documented local SQLite fallback."
  type        = string
  default     = ""
}

variable "upstash_redis_rest_url" {
  description = "Optional Upstash Redis REST URL. Leave blank (the default) to keep the in-memory cache fallback."
  type        = string
  default     = ""
}

variable "upstash_redis_rest_token" {
  description = "Optional Upstash Redis REST token. Leave blank (the default) to keep the in-memory cache fallback."
  type        = string
  default     = ""
}

variable "osv_api_url" {
  description = "Optional override for the OSV.dev API base URL. Blank keeps the built-in default plus the deterministic offline fixture fallback."
  type        = string
  default     = ""
}

variable "epss_api_url" {
  description = "Optional override for the FIRST EPSS API base URL. Blank keeps the built-in default plus the deterministic offline fixture fallback."
  type        = string
  default     = ""
}