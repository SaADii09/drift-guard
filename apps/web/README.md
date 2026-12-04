# DriftGuard Web (`apps/web`)

Next.js (App Router) frontend for DriftGuard — the Rust-powered Terraform /
Dockerfile / IAM blast-radius analyzer with EPSS risk scoring. Serves on
**port 3190**.

## Commands (Bun only — no npm/npx/node)

```bash
bun install          # install dependencies
bun run dev          # start dev server on http://127.0.0.1:3190
bun run build        # production build
bun run typecheck    # tsc --noEmit
bun run lint         # next lint
```

## Status

Step 1 scaffold only — the landing page is a placeholder. The Attack-Path
Graph Explorer, TerraGoat comparison, SARIF inspector, and cold-start
warm-up banner land in **Step 6**.