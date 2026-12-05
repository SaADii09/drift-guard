# DriftGuard Benchmarks — Step 4 TerraGoat Harness

Reproducible benchmark for the DriftGuard Rust scanner over a bundled,
deliberately vulnerable fixture set.

## What the harness measures

`benchmarks/bench_terragoat.py` (Python 3.11+, **stdlib only** — no psutil,
no third-party packages) runs the **release** binary:

```
driftguard scan benchmarks/fixtures/terragoat-equiv --json
```

and records, for one warmup run plus N measured runs (default 5):

- **wall-clock latency in ms** — `time.perf_counter_ns()` around each child
  process; reported as min / median / max / mean. Wall time includes process
  spawn; the release build (`cargo build --release`) is timed separately and
  excluded from the headline numbers;
- **peak child RSS** — stdlib only, no `psutil`. On POSIX it reads
  `resource.getrusage(RUSAGE_CHILDREN).ru_maxrss` (kilobytes → bytes);
  CPython's `resource` module does **not exist on Windows**, so there the
  harness falls back to a `ctypes` `GetProcessMemoryInfo` call reporting
  the child's `PeakWorkingSetSize` in bytes. The value, its raw unit, and
  the method are all recorded in `results.json` (`peak_child_rss_bytes`,
  `peak_child_rss_raw_unit`, `memory_method`) — never an unlabelled number;
- **finding recall** — actual findings are matched against
  `benchmarks/baseline_expected.json` by (file, rule_id) counts; recall is
  reported overall and per rule, and every false negative / false positive is
  written into `results.json`;
- **determinism** — two consecutive `--json` outputs are compared byte for
  byte (`deterministic: true` when equal).

Exit code is `0` **only** when recall is 1.0 with zero mismatches; any false
negative or false positive exits non-zero and prints the mismatch list.

## How to run

From the repository root:

```bash
python benchmarks/bench_terragoat.py              # build release + 5 runs
python benchmarks/bench_terragoat.py --runs 10    # more measured runs
python benchmarks/bench_terragoat.py --skip-build # reuse the release binary
python -m pytest benchmarks/test_bench.py -v      # validate the artifacts
```

`--build-release` is ON by default. The harness works from any working
directory (paths are resolved relative to the repository root).

## Outputs

- `benchmarks/results.json` — machine-readable metrics (runs, timings ms,
  memory bytes, recall overall + per rule, mismatches, environment block:
  OS, `rustc --version`, CPU model via `platform`, timestamp);
- `benchmarks/REPORT.md` — human-readable report with the same numbers.

`benchmarks/test_bench.py` is a fast pytest that validates the baseline and
the post-run `results.json` (shape + recall 1.0). It **skips with a message**
when `results.json` is missing — the benchmark itself is never executed
from inside pytest.

## Fixtures

`benchmarks/fixtures/terragoat-equiv/` — 16 files (12 `.tf`, 1 `Dockerfile`,
3 IAM policy JSON). The vulnerable files model the well-known
[bridgecrew TerraGoat](https://github.com/bridgecrewio/terragoat)
vulnerabilities (public S3 bucket + missing SSE, public unencrypted RDS,
world-open SSH/RDP security groups, unencrypted EBS volumes, open egress,
secrets in `user_data`, public ACL resource, root Docker image with baked
secrets and a `:latest` tag, wildcard IAM policies); three Terraform files
and one IAM policy are deliberately clean so the benchmark has true
negatives. Every file's header comment names its intended rules, and
`baseline_expected.json` was derived by actually running the release binary
and hand-verifying each file against `services/scanner-rs/src/rules.rs`
(all 18 rules DG001–DG018 are exercised; 19 findings expected in total).

**Why bundled?** TerraGoat is cloned from GitHub, but this machine works
offline, and `trivy` and `checkov` are **not installed** here. Shipping an
equivalent fixture set makes the benchmark fully reproducible offline. See
the next section for the honest note on reference figures.

## Reference figures — NOT MEASURED HERE

`trivy` and `checkov` are not installed on this machine, so this harness
**never invokes them and never fabricates their output**. The SPEC quotes
their published scan times as reference baselines — **Trivy < 1 s,
Checkov ~5–6 s** — and `results.json` / `REPORT.md` quote those same figures
under an explicitly labelled `REFERENCE — not measured` status. Every
DriftGuard timing, memory, and recall number in the outputs comes from a
real measured run of the release binary on this machine.

## Files

| file | purpose |
| --- | --- |
| `bench_terragoat.py` | the harness (build, warmup, N runs, recall, determinism) |
| `baseline_expected.json` | ground truth: per-file expected (rule_id, count) |
| `test_bench.py` | pytest validation of baseline + post-run results.json |
| `REPORT.md` | generated human-readable report (written by the harness) |
| `results.json` | generated machine-readable metrics (written by the harness) |
| `fixtures/terragoat-equiv/` | the bundled vulnerable + clean fixture set |