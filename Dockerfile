# syntax=docker/dockerfile:1
# ============================================================================
# DriftGuard web app — Hugging Face Spaces Docker SDK image (Step 9).
#
# WHAT THIS BUILDS
#   A production image of the Next.js DriftGuard dashboard in `apps/web`, served
#   by Bun on port 7860 — the port Hugging Face Spaces proxies public HTTPS
#   traffic to for Docker Spaces.
#
# REQUIRED HUGGING FACE SPACE SETTINGS (set in the Space UI; the repo's root
# README is intentionally untouched by this step)
#   * SDK:            Docker            (Front matter of the Space README:
#                                       `sdk: docker`, plus `app_port: 7860`)
#   * Hardware:       CPU basic (free)
#   * Runtime var:    SCANNER_API_URL = https://<driftguard-scanner>.onrender.com
#                     (also settable as a build-time variable — see the ARG below)
#   * Optional vars:  DATABASE_URL (Neon), UPSTASH_REDIS_REST_URL /
#                     UPSTASH_REDIS_REST_TOKEN (Upstash). Blank today = the
#                     documented local fallbacks (in-memory cache, offline
#                     benchmark file, cold-start banner when the scanner sleeps).
#
# ZERO-COST FIRST
#   The image builds and boots with NO environment variables set. `SCANNER_API_URL`
#   is the only upgrade that changes behavior: with it pointing at the deployed
#   scanner the dashboard works end to end; without it the app still serves and the
#   cold-start banner shown by `ColdStartBanner` / the 503 JSON from the proxy
#   helpers (`apps/web/lib/scanner-api.ts`) is the designed degradation, not a crash.
#   `bun run build` is verified to succeed with the scanner down
#   (apps/web/README.md — "production build (works with the scanner DOWN)").
#
# WHY PORT 7860 AND NOT `bun run start`
#   `apps/web/package.json` pins `next start -p 3190` for the repo's isolated
#   local port, so instead of overriding the script the final stage runs the Next
#   binary directly with `-p 7860` (HF Spaces' exposed port).
#
# Base image: `oven/bun:1.4.5` — the official Bun image, Debian-based (glibc,
# so the Next.js SWC native package resolves its `linux-x64-gnu` build, exactly
# as it does in the repo's local toolchain). The tag is pinned to the Bun version
# the repo's lockfile/devDependencies come from (bun-types ^1.4.5). Smaller
# variants exist (`1.4.5-slim`, `1.4.5-distroless`, `1.4.5-alpine`) if image size
# ever matters; Alpine is musl, so it would swap the SWC binary too.
#
# HF Spaces runs containers with user ID 1000; the oven/bun image already ships a
# `bun` user at uid 1000/gid 1000 with HOME=/home/bun, so the final stage simply
# switches to it (HF's own guidance for Docker Spaces).
# ============================================================================

ARG BUN_IMAGE=oven/bun:1.4.5

# ---------------------------------------------------------------- deps ------
# Isolated dependency layer: only the manifests are copied here so the lockfile
# install is cached until package.json / bun.lock actually change.
FROM ${BUN_IMAGE} AS deps
WORKDIR /app/apps/web
COPY apps/web/package.json apps/web/bun.lock ./
RUN bun install --frozen-lockfile

# ------------------------------------------------------------- builder ------
FROM ${BUN_IMAGE} AS builder
WORKDIR /app/apps/web
# node_modules is baked in from the deps stage (never reinstalled from source).
COPY --from=deps /app/apps/web/node_modules ./node_modules
COPY apps/web/ ./
# Production build. No scanner and no network calls are needed: page rendering
# is `force-dynamic` and every scanner call happens per request at runtime.
# `next build` type-checks with the project-local TypeScript (typescript is a
# devDependency, so it lands in node_modules from the deps stage).
RUN bun run build

# -------------------------------------------------------------- runner ------
FROM ${BUN_IMAGE} AS runner

ENV NODE_ENV=production
# HF Spaces proxies public traffic to port 7860; 0.0.0.0 so the container's
# listener is reachable from the Space's reverse proxy.
ENV PORT=7860
ENV HOSTNAME=0.0.0.0

# Scanner upstream. Left at the documented local default (http://127.0.0.1:8190)
# the app boots fine and shows the cold-start banner; set it — at build time with
# `--build-arg SCANNER_API_URL=...` (HF "Variables", Build time) or at runtime in
# the Space's variables — to point at the deployed Render scanner service.
ARG SCANNER_API_URL=http://127.0.0.1:8190
ENV SCANNER_API_URL=${SCANNER_API_URL}

# Own the working directories before dropping privileges (uid 1000 = HF Spaces,
# already the oven/bun image's `bun` user, HOME=/home/bun).
RUN mkdir -p /app/apps/web /app/benchmarks
USER bun
WORKDIR /app/apps/web

# Only the runtime artifacts are carried over — no source tree, and no .next
# cache/build metadata beyond what `next start` needs. (apps/web has no `public/`
# directory, so nothing is copied for it; Next serves its compiled output only.)
COPY --from=builder --chown=bun:bun /app/apps/web/.next ./.next
COPY --from=builder --chown=bun:bun /app/apps/web/node_modules ./node_modules
COPY --from=builder --chown=bun:bun /app/apps/web/package.json ./package.json
COPY --from=builder --chown=bun:bun /app/apps/web/next.config.ts ./next.config.ts
# The TerraGoat benchmark card reads `benchmarks/results.json` at request time
# (apps/web/app/api/benchmark/route.ts) via `${cwd}/../../benchmarks/results.json`;
# with WORKDIR /app/apps/web this path is /app/benchmarks/results.json.
COPY --chown=bun:bun benchmarks/results.json /app/benchmarks/results.json

# `next start -p 7860` (package.json hard-codes 3190 for the repo's local port).
# Bun runs the Next CLI directly: the oven/bun image does not ship a separate
# Node.js, but it DOES put `bun` on PATH as `node`
# (`/usr/local/bun-node-fallback-bin/node` symlink, see the image ENV), so the
# `#!/usr/bin/env node` shebang in node_modules/.bin/next resolves and runs.
CMD ["bun", "./node_modules/.bin/next", "start", "-p", "7860"]