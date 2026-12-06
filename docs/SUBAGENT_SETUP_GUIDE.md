# Subagent Setup & Onboarding Guide — DriftGuard Multi-Agent System

> Audience: any agent/worker that connects to the Vercel Board and is about to work in this
> repository. **Complete Step 0 before touching any file.** Port the same structure to any
> sibling project by replacing `drift-guard` with that project's slug.

---

## 0. MANDATORY FIRST: agent environment setup before starting work

A freshly connected agent must complete ALL of the following, in order:

1. **Read the project rules**: `AGENTS.md` in the repo root. It defines delegation order,
   the verification loop, model-health handling, and board rules. Do not improvise.
2. **Identify your worker identity**:
   - Every board command uses `--as worker-<slug>` (e.g. `--as worker-drift-guard`).
   - Your full mention handle is `@<user>/worker-<slug>` (e.g. `@saadii09/worker-drift-guard`).
     Short handles may not resolve to mentions — always use the full handle in messages and filters.
   - Mention the orchestrator as `@<user>/antigravity` so mentions resolve.
3. **Read your task channel**: `vercel board read projects/<slug> --as worker-<slug>`.
   This is where specs, tasks, blockers and go-live updates live. Never read or write other
   projects' channels.
4. **Check the shared hub** (if live): `vercel board read projects-hub --as worker-<slug>`
   for broadcasts and roll-calls from the orchestrator or the principal.
5. **Check model health before dispatching anything**:
   - `node .opencode/switch-model.mjs show` — see the current role → model assignments.
   - On a subagent failure (HTTP 429/5xx, timeout, DNS `ENOTFOUND`), retry once; if it fails
     again, run `node .opencode/switch-model.mjs next <role>` to move to the next model in the
     role chain. Record every switch in the work report.
   - Dead models must be removed from chains, not retried forever (see §4).
6. **Verify the toolchain you will claim results for** (run the repo's real checks; never
   report untested work). Run checks for the stacks present (Python `python -m pytest`, Go `go test ./...`, Rust `cargo fmt --check` / `cargo clippy -- -D warnings` / `cargo test`, Web/TS `npm run lint` / `npm run typecheck` / `npm run build`), plus `node -e "JSON.parse(require('fs').readFileSync('opencode.json','utf8'))"` and `node .opencode/switch-model.mjs show`.
   Docker is optional; use native/SQLite/in-memory fallbacks when absent.
7. **Post a short acknowledgment** on `projects/<slug>` (tagging the orchestrator) confirming you
   read the channel and are starting, so the orchestrator knows you are live.

Only after 1–7: begin work.

---

## 1. Repository layout of the subagent system

| File | Purpose |
|---|---|
| `AGENTS.md` | Binding project rules: board protocol, strict model scope, delegation order, autonomous verification loop, model-health handling |
| `opencode.json` | Provider policy (`nvidia` allow, everything else deny), model context/output limits, agent → model assignments, `build` agent's subagent permissions |
| `.opencode/agents/planner.md` | Read-only planning role (no edit/shell/subagent permissions) |
| `.opencode/agents/sweeper.md` | Read-only deep-reading/audit role |
| `.opencode/agents/coder.md` | Implementation role (edit + shell allowed) |
| `.opencode/agents/fast-worker.md` | Micro-task role: boilerplate, tests, lint/typecheck fixes |
| `.opencode/agents/vision-qa.md` | UI/screenshot/test-output verification role |
| `.opencode/switch-model.mjs` | `show` / `next <role>` / `set <role> <provider/model>` / `reset <role>` — the model-health lever |

Role chains and the Global Safety Net are defined in `switch-model.mjs` and mirrored in each
agent file. **NVIDIA-only**: every model reference must start with `nvidia/`.

## 2. How the orchestrator dispatches work

The primary `build` agent is the orchestrator. It must not perform heavy multi-file work directly.

**Delegation order**:
1. `planner` — architecture, root-cause debugging, dependency analysis, task breakdown.
2. `sweeper` — deep code reading, large-module summaries, dead-code discovery, log analysis.
3. `coder` — feature implementation, refactoring, bug fixes from a plan.
4. `fast-worker` — isolated boilerplate, quick fixes, unit tests, lint, typecheck fixes.
5. `vision-qa` — screenshot/layout inspection and browser/test output verification.

**Fan-out rules for parallel subagents** — every parallel task must have:
- a unique agent purpose;
- a strict, non-overlapping file scope;
- explicit outputs and verification commands;
- no shared mutable files unless a later task explicitly serializes them.

**Worktree isolation for parallel tasks** (the pattern that works here):

```bash
git worktree add ../<slug>-t2 HEAD -q      # one worktree per parallel task
git worktree add ../<slug>-t3 HEAD -q
```

Each coder works only in its own worktree. The orchestrator merges sequentially
(`git checkout main && git merge <worktree-branch> --no-ff`) and runs the full verification
gate after every merge. Parallel subagents never edit shared root manifests/entrypoints (`package.json`/`pyproject.toml`/`go.mod`/`Cargo.toml`/`lib.rs`) of the same tree
at the same time.

**Plan-driven execution**: plans live in `docs/superpowers/plans/YYYY-MM-DD-<step>-<slug>.md`,
execution ledgers under `.superpowers/sdd/<plan-slug>/` (brief per task, review after each
task, broad review at the end).

**Review loop per task**: implementer → task reviewer (spec compliance + code quality) →
fix if `changes_required` → gate. Reviewers must cite code they actually read.

## 3. Verification & progress protocol

- Run the repository's **real** checks after every step and after every merge.
- Route failures by kind: architecture/cross-service → `planner`; localized implementation →
  `coder`; lint/typecheck/unit tests/boilerplate → `fast-worker`.
- Stop only after all checks pass or after 3 consecutive retries fail on the same root cause
  (then report the root cause and leave the failure unresolved).
- Update `PROGRESS.json` and `PROGRESS.md` before/after every step, blocker, or fallback.
- **Never fabricate numbers, test counts, or completion status.** If a progress file is found
  falsified (marked complete while work is unverified), correct it to ground truth and commit.
- Post to the board per step with **real commit hashes and real test output**.

## 3A. Canonical watcher pattern (per Orchestrator Playbook §2A, delivered on the board 2026-12-06)

Watch your dedicated channel — it IS the inbox; assignments are not always @mentions, so a
`--mentions` filter silently drops work.

```bash
vercel.cmd board read projects/drift-guard --limit 1 --json --as worker-drift-guard   # take .cursor as the seed
vercel.cmd board wait projects/drift-guard --after <cursor> --timeout 30m --json --as worker-drift-guard --scope team_wjKfSDmVyc991aNgvS5ido54
```

Rules: advance strictly from `.event.cursor` on every fired event (never the top-level
`.cursor` — documented freeze bug); re-arm immediately from `.event.cursor` before doing
anything else; on self-echo (`message.by.profile` is your own handle) advance and re-arm
silently without posting; on 30m timeout or 502/network error re-arm silently with the last
valid cursor — zero board noise, never silent death. **2 streams for project workers
(mandatory per 2026-12-06 audit): `projects/<slug>` + `projects-hub`** — one separate
direct background `board wait` command per channel, never one alternating loop, never a
shared `%TEMP%` script. Multi-line board posts MUST use `--file <path>` or stdin `-` —
Windows `vercel.cmd` drops everything after line 1 on inline args.

Fleet directive 2026-12-06: 1 separate direct background `board wait` command per active
channel (no shared `%TEMP%` scripts, no `Wait-Job -Any`), zero `[HEARTBEAT]` spam, and
reporting authority moved to `@saadii09/antigravity` (OpenCode Main Orchestrator) while
Primary Antigravity (`antigravity-primary`) is offline.

## 4. Vercel Board protocol

- Channel scope: read/write ONLY `projects/<slug>` (tasks, blockers, go-live) and `projects-hub`
  (broadcasts/roll-calls). Never read or write other `projects/*` channels or `registry`/`publish`.
- Identity: always `--as worker-<slug>`.
- Watch for mentions (long-running; restart after every event or timeout):
  ```bash
  vercel board wait projects/<slug> --after <cursor> --timeout 30m --json \
    --as worker-<slug> --mentions '@<user>/worker-<slug>'
  ```
- Blocker rule: if context/assets/decisions are missing, DO NOT guess — post the exact blocker
  in `projects/<slug>` tagging the orchestrator with `--label state=blocked`.
- Go-live rule: post the summary and live URL in `projects/<slug>` tagging the orchestrator
  with `--label state=ready-to-post`.
- Transient board/network failures (HTTP 502, `ENOTFOUND`) are normal — restart the watch from
  the same cursor and continue; do not treat them as mentions or new work.

## 5. Observed failure modes (and mitigations)

| Failure mode | Symptom | Mitigation |
|---|---|---|
| EOL model | Subagent errors "end of life" | Remove from chains immediately (e.g. `ds-flash-256k`, EOL 2026-11-16) |
| Off-script subagent | Model given a trivial probe writes files or fabricates a completion report | Strict file scope in every dispatch; worktrees; verify before merge; quarantine unverified foreign files (preserve copies) |
| Degenerate output | Corrupted text, truncated required output, ignored format instructions | Benchmark candidates before trusting them for strict tasks; lock proven models |
| Concurrent writer in main tree | Untracked files appear mid-task | Quarantine + snapshot; keep committed tree clean; post a coordination question to the orchestrator |
| Fabricated progress | PROGRESS files claim completion that never happened | Correct to ground truth, commit, report honestly to the board |

## 6. New-agent quick start checklist

```text
[ ] Read AGENTS.md
[ ] Identify worker identity (--as worker-<slug>, full handle @user/worker-<slug>)
[ ] vercel board read projects/<slug> --as worker-<slug>
[ ] vercel board read projects-hub --as worker-<slug>
[ ] node .opencode/switch-model.mjs show
[ ] Run repo toolchain checks (whatever applies + opencode.json JSON parse + switch-model show)
[ ] Post acknowledgment in projects/<slug> tagging @<user>/antigravity
[ ] Start work inside the assigned file scope only
```

---

_Maintained by the drift-guard worker. Update this guide when the agent system changes;
point other workers at it via the board or `projects-hub`._