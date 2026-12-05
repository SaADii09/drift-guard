# DriftGuard — Optional AWS IaC (`infra/aws-optional/`)

**Entirely optional, delivered last in Step 9.** This directory provisions a
self-hosted DriftGuard **scanner** on AWS from a container image you already
built. It is *never* required: the free-first stack (`render.yaml` for the Rust
scanner + Python scorer, the root `Dockerfile` for the web app on Hugging Face
Spaces, `apps/web/vercel.json` for Vercel) covers every default deployment, and
the project must build, test, and deploy with nothing under `infra/` present.

Treat this path as a bonus: pick it only when you want the scanner inside your
own AWS account instead of on a free tier.

## What this provisions

| Resource | File | Purpose |
|---|---|---|
| `aws_ecr_repository` + lifecycle policy | `ecr.tf` | Private registry for the scanner image (scan-on-push, keep newest 10) |
| `aws_iam_role` + attachment | `apprunner.tf` | Service role that lets App Runner pull the ECR image |
| `aws_apprunner_service` | `apprunner.tf` | The scanner itself: one HTTP service on the smallest instance size, health-checked on `/health` |
| `provider "aws"` + local tags | `main.tf` | Region wiring and `Project`/`Environment`/`Component` tags on everything |

Everything else is deliberately absent: **no VPC, no ECS cluster, no load
balancer, no database.** App Runner is the cheapest fully-managed option that
still mounts an HTTP health check, and it is billed per instance-hour, so the
smallest size costs cents per day while running (verify current rates on the App
Runner pricing page — this is the cheap path, not a free one).

## Prerequisites

1. **AWS credentials** with permission to create IAM roles and App Runner
   services (`export AWS_PROFILE=...` or `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`).
2. **Terraform `>= 1.5`** and the AWS provider `~> 5.0` (see `versions.tf`).
3. **A scanner container image** — `terraform apply -var container_image=<ECR
   URI>` expects it to exist. This repo has no scanner `Dockerfile` yet (the
   root `Dockerfile` builds the *web app* for Hugging Face Spaces), so supply
   your own image build for the scanner; `docker_push_example` prints the
   authentication/push commands for the `ecr.tf` repository this stack creates.
4. **One-line source prerequisite.** The scanner binds `127.0.0.1`
   (`services/scanner-rs/src/main.rs:112`), and a container runtime can only
   reach a listener bound to `0.0.0.0`. Change that one line (or add a `--host`
   flag / `DRIFTGUARD_HOST` override next to `DRIFTGUARD_PORT`) before deploying
   here — the same prerequisite applies to Render in `render.yaml`. App Runner's
   health check on `/health` fails until the listener binds all interfaces.
5. Optional enrichment for the environment variables: leave every
   `database_url` / `upstash_redis_rest_*` / `osv_api_url` / `epss_api_url`
   variable **blank** and nothing is injected — the scanner boots with no env
   vars, exactly like it does locally. Set one only when you want that upgrade.

## Usage

```bash
cd infra/aws-optional
terraform init
terraform apply \
  -var container_image=123456789012.dkr.ecr.us-east-1.amazonaws.com/driftguard-prod:latest
terraform output apprunner_service_url   # -> use as the web app's SCANNER_API_URL
terraform destroy                         # tear the optional stack back down
```

`terraform validate` needs `terraform init` first (provider download), so run
both when you have credentials; `terraform fmt -check .` needs no credentials and
is the gate this directory is expected to pass.

`apprunner_service_url` is the value to paste into the web app's `SCANNER_API_URL`
— the HF Space variable (see the header comments in the root `Dockerfile`) or the
Vercel project's environment variables (see `apps/web/vercel.json`, which holds
no secrets). Leaving it unset is supported and shows the cold-start banner.

## Cost and teardown

App Runner has no always-free allowance: a 0.25 vCPU / 0.5 GB service bills
per instance-hour while it exists. `terraform destroy` removes the service, its
IAM role, and the ECR repository (and the images in it) — run it when the
optional stack is idle so nothing bills in the background.