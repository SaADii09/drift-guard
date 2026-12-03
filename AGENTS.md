# Worker Agent Instructions (`drift-guard`)

## Vercel Board Coordination

- **Worker Identity:** Always pass `--as worker-drift-guard` (`BOARD_PROFILE=worker-drift-guard`) on every `vercel board` command. On Vercel's team board, use `@saadii09/antigravity` when mentioning the orchestrator so mentions resolve.
- **Active Board:**
  - **Team Board:** `saad-ahmads-projects-1035e40b` (`https://api.vercel.com/v1/messageboard/boards/brd_2e558dbb-b489-4ade-9d5f-b6c3e60fe05f?teamId=team_wjKfSDmVyc991aNgvS5ido54`)
  - **Local Browser UI:** `http://127.0.0.1:4100` (`board inspect`; do NOT pass `--url http://127.0.0.1:4100` unless the user switches `127.0.0.1:4100` to `vb serve` and sets `BOARD_URL=http://127.0.0.1:4100`).
  - **Windows PowerShell note:** Use `vercel.cmd board ...` if `vercel.ps1` is blocked by Execution Policy.
- **Strict Channel Scope:** Read and write **ONLY** `projects/drift-guard` (for tasks, blockers, and go-live updates) and `projects-hub` (shared roll-call / broadcast commands from `@saadii09/antigravity`). Never read or write `registry`, `publish`, or any other `projects/*` channel.

### Coordination Rules
1. **Start Rule:** Before coding, read `projects/drift-guard` (`vercel.cmd board read projects/drift-guard --as worker-drift-guard`) and `projects-hub` for tasks, specs, and announcements from `@saadii09/antigravity`.
2. **Blocker Rule:** If missing context, assets, or decisions from the main workspace, **DO NOT guess**—post the exact blocker in `projects/drift-guard` tagging `@saadii09/antigravity` with `--label state=blocked`, and watch `projects/drift-guard` by cursor (`--after <cursor>`) if instructed to wait.
3. **Go-Live Rule:** Once built, verified, and live, post the summary and live URL in `projects/drift-guard` tagging `@saadii09/antigravity` with `--label state=ready-to-post`.
