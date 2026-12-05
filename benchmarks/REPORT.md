# DriftGuard — TerraGoat-Equivalent Benchmark Report

Generated: 2026-12-05T18:28:42.715195+00:00

## What this measures

Real `driftguard scan` latency, peak child RSS, and finding recall over the
bundled vulnerable fixture set `benchmarks/fixtures/terragoat-equiv` (16 files, 19 expected findings).

## Environment

- OS: Windows 11 10.0.22631
- Platform: Windows-11-10.0.22631-SP0
- CPU: Intel64 Family 6 Model 158 Stepping 9, GenuineIntel
- Python: 3.13.1
- rustc: rustc 1.100.1 (20ddd0171 2026-11-25)
- cargo: cargo 1.100.1 (3acc79c0c 2026-11-05)
- Binary: `services/scanner-rs/target/release/driftguard.exe`

## Latency (release binary, `driftguard scan <fixtures> --json`)

| run | wall ms | findings | exit code | child peak RSS (bytes) |
| --- | --- | --- | --- | --- |
| 1 | 13.182 | 19 | 0 | 4960256 |
| 2 | 14.551 | 19 | 0 | 4960256 |
| 3 | 14.951 | 19 | 0 | 4947968 |
| 4 | 15.722 | 19 | 0 | 4956160 |
| 5 | 15.199 | 19 | 0 | 4964352 |

min **13.182 ms** · median **14.951 ms** · max **15.722 ms** · mean 14.721 ms over 5 measured runs (warmup 42.160 ms excluded).

Wall time includes process spawn; the release build itself (0 ms) is reported separately and excluded from the headline numbers.

## Memory (peak child RSS)

- Peak child RSS: **4964352 bytes** across 5 measured runs.
- Method: ctypes psapi GetProcessMemoryInfo PeakWorkingSetSize (bytes) — stdlib fallback because CPython's resource module does not exist on Windows
- Raw unit: bytes (GetProcessMemoryInfo PeakWorkingSetSize)
- Windows CPython has no `resource` module, so peak RSS comes from ctypes GetProcessMemoryInfo(PeakWorkingSetSize): peak WORKING SET in BYTES (physical memory; commit would be PeakPagefileUsage).

## Recall vs `baseline_expected.json`

**Overall recall: 1.0000** (TP 19, FN 0, FP 0)

| rule | TP | FN | FP | recall |
| --- | --- | --- | --- | --- |
| DG001 | 1 | 0 | 0 | 1.00 |
| DG002 | 1 | 0 | 0 | 1.00 |
| DG003 | 1 | 0 | 0 | 1.00 |
| DG004 | 1 | 0 | 0 | 1.00 |
| DG005 | 1 | 0 | 0 | 1.00 |
| DG006 | 1 | 0 | 0 | 1.00 |
| DG007 | 1 | 0 | 0 | 1.00 |
| DG008 | 2 | 0 | 0 | 1.00 |
| DG009 | 1 | 0 | 0 | 1.00 |
| DG010 | 1 | 0 | 0 | 1.00 |
| DG011 | 1 | 0 | 0 | 1.00 |
| DG012 | 1 | 0 | 0 | 1.00 |
| DG013 | 1 | 0 | 0 | 1.00 |
| DG014 | 1 | 0 | 0 | 1.00 |
| DG015 | 1 | 0 | 0 | 1.00 |
| DG016 | 1 | 0 | 0 | 1.00 |
| DG017 | 1 | 0 | 0 | 1.00 |
| DG018 | 1 | 0 | 0 | 1.00 |

No false negatives or false positives against the baseline.

## Determinism

- Two consecutive `--json` outputs byte-equal: **True**
- SHA-256 of the probe stdout: `32b97597ede4ee999b5f223c540cab5eca2f2f30dc6be00145aec61c414e3bf8`
- `deterministic: True`

## Reference figures — NOT MEASURED HERE

`trivy` and `checkov` are **not installed** on this machine and this
harness never invokes them. The figures below are quoted from `SPEC.md`
for context only; they are reference baselines, not measurements, and no
Trivy/Checkov numbers were fabricated:

| tool | figure | status | source |
| --- | --- | --- | --- |
| trivy | <1s | REFERENCE — not measured | SPEC.md section 2 (reference baseline, not measured) |
| checkov | ~5-6s | REFERENCE — not measured | SPEC.md section 2 (reference baseline, not measured) |
| driftguard | measured by this harness (see timing_ms) | MEASURED by this harness | benchmarks/bench_terragoat.py (this run) |

## How to reproduce

```bash
cd <drift-guard repo root>
python benchmarks/bench_terragoat.py            # build release + 5 runs
python benchmarks/bench_terragoat.py --runs 10   # more measured runs
python benchmarks/bench_terragoat.py --skip-build # reuse the release binary
python -m pytest benchmarks/test_bench.py -v
```

Same inputs, fixed run order, sorted output: two consecutive runs of this
harness produce the same recall and byte-identical scan stdout.
