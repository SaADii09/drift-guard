#!/usr/bin/env python3
"""DriftGuard Step 4 — reproducible TerraGoat-equivalent benchmark harness.

Measures the real cost of `driftguard scan` over the bundled vulnerable
fixture set (`benchmarks/fixtures/terragoat-equiv`):

- wall-clock latency in milliseconds (`time.perf_counter_ns`), reported as
  min / median / max over N measured runs after one warmup run;
- peak child-process RSS, stdlib only (see `child_peak_rss_bytes`: POSIX
  `resource.getrusage(RUSAGE_CHILDREN).ru_maxrss` in kilobytes; on Windows
  CPython has no `resource` module, so a ctypes `GetProcessMemoryInfo`
  fallback reports `PeakWorkingSetSize` in bytes). The value AND its unit
  are always labelled in the output — nothing is fabricated;
- finding recall against `benchmarks/baseline_expected.json` (ground truth
  derived from the fixture set and hand-verified against `src/rules.rs`);
- a determinism check: two consecutive `--json` outputs must be byte-equal.

`trivy` and `checkov` are NOT installed on this machine and are NOT invoked
by this harness. Their figures below are REFERENCE numbers quoted from
`SPEC.md` (Trivy < 1 s, Checkov ~5-6 s) and are explicitly labelled
reference-not-measured; nothing in this report fabricates their output.

Outputs (both written on every run):

- `benchmarks/results.json` — machine-readable metrics
- `benchmarks/REPORT.md`    — human-readable report

Exit codes: 0 only when recall == 1.0 with zero false negatives and zero
false positives (any mismatch exits non-zero and is printed).

Usage (from the repository root):

    python benchmarks/bench_terragoat.py                 # build + 5 runs
    python benchmarks/bench_terragoat.py --runs 10       # more runs
    python benchmarks/bench_terragoat.py --skip-build    # reuse release bin
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import importlib.util
import json
import platform
import re
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

BENCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = BENCH_DIR.parent

MANIFEST_REL = "services/scanner-rs/Cargo.toml"
BINARY_REL = (
    "services/scanner-rs/target/release/driftguard.exe"
    if platform.system() == "Windows"
    else "services/scanner-rs/target/release/driftguard"
)
FIXTURE_REL = "benchmarks/fixtures/terragoat-equiv"
BASELINE_PATH = BENCH_DIR / "baseline_expected.json"
RESULTS_PATH = BENCH_DIR / "results.json"
REPORT_PATH = BENCH_DIR / "REPORT.md"

SCHEMA = "driftguard-benchmark/1"
RULE_PATTERN = re.compile(r"^DG\d{3}$")
RULE_CATALOG = tuple(f"DG{number:03}" for number in range(1, 19))
IS_WINDOWS = platform.system() == "Windows"
HAS_RESOURCE = importlib.util.find_spec("resource") is not None

# REFERENCE figures quoted verbatim from SPEC.md section 2 — never measured,
# never invented: trivy and checkov are not installed on this machine.
REFERENCE_FIGURES = {
    "trivy": {
        "value": "<1s",
        "source": "SPEC.md section 2 (reference baseline, not measured)",
        "measured": False,
    },
    "checkov": {
        "value": "~5-6s",
        "source": "SPEC.md section 2 (reference baseline, not measured)",
        "measured": False,
    },
    "driftguard": {
        "value": "measured by this harness (see timing_ms)",
        "source": "benchmarks/bench_terragoat.py (this run)",
        "measured": True,
    },
}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


class ProcessMemoryCounters(ctypes.Structure):
    """PROCESS_MEMORY_COUNTERS (psapi) — Windows layout for
    GetProcessMemoryInfo."""

    _fields_ = [
        ("cb", ctypes.c_ulong),
        ("PageFaultCount", ctypes.c_ulong),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def windows_peak_working_set_bytes(handle: int) -> int | None:
    """Peak working set of a (possibly already-exited) child process handle.

    Stdlib-only Windows fallback because CPython's `resource` module is
    Unix-only. The Popen handle stays valid after the child exits, and
    `PeakWorkingSetSize` is retained in the process object.
    """
    try:
        counters = ProcessMemoryCounters()
        counters.cb = ctypes.sizeof(ProcessMemoryCounters)
        ok = ctypes.windll.psapi.GetProcessMemoryInfo(
            ctypes.c_void_p(handle),
            ctypes.byref(counters),
            ctypes.c_ulong(counters.cb),
        )
    except OSError:
        return None
    return int(counters.PeakWorkingSetSize) if ok else None


def child_peak_rss_bytes(handle: int | None = None) -> int | None:
    """Peak RSS of the most recently reaped child, in bytes, plus its unit.

    - POSIX: `resource.getrusage(RUSAGE_CHILDREN).ru_maxrss` is in
      kilobytes -> multiplied by 1024.
    - Windows: CPython ships no `resource` module, so the ctypes
      `GetProcessMemoryInfo` fallback reports `PeakWorkingSetSize` directly
      in bytes.
    """
    if HAS_RESOURCE:
        import resource  # Unix-only, hence the guarded import

        raw_kb = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
        return int(raw_kb) * 1024
    if handle is None:
        return None
    return windows_peak_working_set_bytes(handle)


def rss_method_note() -> tuple[str, str, str]:
    """(raw_unit, memory_method, unit_note) for the current platform."""
    if HAS_RESOURCE:
        return (
            "kilobytes (resource.getrusage ru_maxrss)",
            "resource.getrusage(RUSAGE_CHILDREN).ru_maxrss (kilobytes), x1024 for bytes",
            "POSIX ru_maxrss is in kilobytes; peak_child_rss_bytes = raw * 1024.",
        )
    return (
        "bytes (GetProcessMemoryInfo PeakWorkingSetSize)",
        "ctypes psapi GetProcessMemoryInfo PeakWorkingSetSize (bytes) — stdlib fallback "
        "because CPython's resource module does not exist on Windows",
        "Windows CPython has no `resource` module, so peak RSS comes from ctypes "
        "GetProcessMemoryInfo(PeakWorkingSetSize): peak WORKING SET in BYTES "
        "(physical memory; commit would be PeakPagefileUsage).",
    )


def execute(argv: list[str]) -> dict[str, Any]:
    """Run a command at the repo root; capture raw stdout/stderr, wall ms,
    and the child's peak RSS (bytes)."""
    start_ns = time.perf_counter_ns()
    with tempfile.TemporaryFile() as out_file, tempfile.TemporaryFile() as err_file:
        proc = subprocess.Popen(
            argv,
            cwd=REPO_ROOT,
            stdout=out_file,
            stderr=err_file,
        )
        returncode = proc.wait()
        handle = getattr(proc, "_handle", None)
        out_file.seek(0)
        err_file.seek(0)
        out_bytes = out_file.read()
        err_bytes = err_file.read()
    wall_ms = (time.perf_counter_ns() - start_ns) / 1_000_000.0
    return {
        "argv": argv,
        "returncode": returncode,
        "stdout": out_bytes.decode("utf-8", errors="replace"),
        "stdout_bytes": out_bytes,
        "stderr": err_bytes.decode("utf-8", errors="replace"),
        "wall_ms": wall_ms,
        "peak_rss_bytes": child_peak_rss_bytes(handle),
    }


def command_version(argv: list[str]) -> str:
    result = execute(argv)
    text = (result["stdout"] + result["stderr"]).strip()
    return text or "unavailable"


# ---------------------------------------------------------------------------
# Baseline / recall
# ---------------------------------------------------------------------------


def load_baseline() -> dict[str, dict[str, int]]:
    """Load baseline_expected.json into {file: {rule_id: count}}.

    Keys starting with "_" are documentation and are ignored.
    """
    data = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
    expected: dict[str, dict[str, int]] = {}
    for path, rules in data.items():
        if path.startswith("_"):
            continue
        per_rule: dict[str, int] = {}
        for entry in rules:
            rule_id = entry["rule_id"]
            if not (RULE_PATTERN.match(rule_id) and rule_id in RULE_CATALOG):
                raise SystemExit(
                    f"baseline: {path} lists unknown rule id {rule_id!r} "
                    "(expected DG001..DG018)"
                )
            count = int(entry["count"])
            if count < 1:
                raise SystemExit(
                    f"baseline: {path} {rule_id} has non-positive count {count}"
                )
            per_rule[rule_id] = per_rule.get(rule_id, 0) + count
        expected[path] = per_rule
    return expected


def check_baseline_keys(expected: dict[str, dict[str, int]]) -> None:
    """Fail fast if two baseline keys are substrings of one another (the
    harness matches findings by path substring, so matching must be
    unambiguous)."""
    keys = sorted(expected, key=len, reverse=True)
    for longer in keys:
        for shorter in keys:
            if shorter != longer and shorter in longer:
                raise SystemExit(
                    f"baseline key {shorter!r} is a substring of {longer!r}; "
                    "substring matching would be ambiguous"
                )


def finding_file_key(finding_file: str, fixture_rel: str, baseline_keys: list[str]) -> str:
    """Map a finding's file path onto a baseline key.

    Prefer the path relative to the fixture directory (the harness runs the
    binary with the fixture directory as a relative path, so findings carry
    `benchmarks/fixtures/terragoat-equiv/<name>`); fall back to substring
    matching on the baseline keys.
    """
    norm = finding_file.replace("\\", "/")
    marker = fixture_rel + "/"
    if marker in norm:
        return norm.split(marker, 1)[1]
    for key in sorted(baseline_keys, key=len, reverse=True):
        if key in norm:
            return key
    return norm


def actual_counts(
    scan_stdout: str, fixture_rel: str, baseline_keys: list[str]
) -> dict[str, dict[str, int]]:
    """Aggregate a scan's findings into {file: {rule_id: count}}."""
    result = json.loads(scan_stdout)
    counts: dict[str, dict[str, int]] = {}
    for finding in result.get("findings", []):
        file_key = finding_file_key(finding.get("file", ""), fixture_rel, baseline_keys)
        rule_id = finding.get("rule_id", "")
        counts.setdefault(file_key, {})
        counts[file_key][rule_id] = counts[file_key].get(rule_id, 0) + 1
    return counts


def compute_recall(
    expected: dict[str, dict[str, int]], actual: dict[str, dict[str, int]]
) -> dict[str, Any]:
    """Overall + per-rule recall, with false negatives / false positives."""
    mismatches: list[dict[str, Any]] = []
    tp_total = fn_total = fp_total = 0
    per_rule: dict[str, dict[str, int]] = {}

    def bucket(rule_id: str) -> dict[str, int]:
        return per_rule.setdefault(rule_id, {"tp": 0, "fn": 0, "fp": 0})

    for file_key in sorted(set(expected) | set(actual)):
        exp_rules = expected.get(file_key, {})
        act_rules = actual.get(file_key, {})
        for rule_id in sorted(set(exp_rules) | set(act_rules)):
            exp = exp_rules.get(rule_id, 0)
            act = act_rules.get(rule_id, 0)
            tp = min(exp, act)
            bucket(rule_id)["tp"] += tp
            if act < exp:
                fn = exp - act
                bucket(rule_id)["fn"] += fn
                fn_total += fn
                mismatches.append(
                    {
                        "kind": "false_negative",
                        "file": file_key,
                        "rule_id": rule_id,
                        "expected": exp,
                        "actual": act,
                    }
                )
            if act > exp:
                fp = act - exp
                bucket(rule_id)["fp"] += fp
                fp_total += fp
                mismatches.append(
                    {
                        "kind": "false_positive",
                        "file": file_key,
                        "rule_id": rule_id,
                        "expected": exp,
                        "actual": act,
                    }
                )
            tp_total += tp

    denominator = tp_total + fn_total
    recall = 1.0 if denominator == 0 else tp_total / denominator
    per_rule_recall = {
        rule_id: {
            "tp": counts["tp"],
            "false_negatives": counts["fn"],
            "false_positives": counts["fp"],
            "recall": (
                1.0
                if counts["tp"] + counts["fn"] == 0
                else counts["tp"] / (counts["tp"] + counts["fn"])
            ),
        }
        for rule_id, counts in sorted(per_rule.items())
    }
    return {
        "true_positives": tp_total,
        "false_negatives": fn_total,
        "false_positives": fp_total,
        "recall": round(recall, 6),
        "per_rule": per_rule_recall,
        "mismatches": mismatches,
    }


# ---------------------------------------------------------------------------
# Output rendering
# ---------------------------------------------------------------------------


def render_report(results: dict[str, Any]) -> str:
    timing = results["timing_ms"]
    memory = results["memory"]
    recall = results["recall"]
    env = results["environment"]
    lines: list[str] = []
    add = lines.append

    add("# DriftGuard — TerraGoat-Equivalent Benchmark Report")
    add("")
    add(f"Generated: {results['generated_at']}")
    add("")
    add("## What this measures")
    add("")
    add("Real `driftguard scan` latency, peak child RSS, and finding recall over the")
    add(
        f"bundled vulnerable fixture set `{results['fixture_dir']}` "
        f"({results['fixture_file_count']} files, "
        f"{results['expected_findings']} expected findings)."
    )
    add("")

    add("## Environment")
    add("")
    add(f"- OS: {env['os']}")
    add(f"- Platform: {env['platform']}")
    add(f"- CPU: {env['cpu']}")
    add(f"- Python: {env['python']}")
    add(f"- rustc: {env['rustc']}")
    add(f"- cargo: {env['cargo']}")
    add(f"- Binary: `{results['binary']}`")
    add("")

    add("## Latency (release binary, `driftguard scan <fixtures> --json`)")
    add("")
    add("| run | wall ms | findings | exit code | child peak RSS (bytes) |")
    add("| --- | --- | --- | --- | --- |")
    for run in results["runs"]:
        add(
            f"| {run['index']} | {run['wall_ms']:.3f} | {run['findings']} | "
            f"{run['exit_code']} | {run['peak_child_rss_bytes']} |"
        )
    add("")
    add(
        f"min **{timing['min']:.3f} ms** · median **{timing['median']:.3f} ms** · "
        f"max **{timing['max']:.3f} ms** · mean {timing['mean']:.3f} ms "
        f"over {results['run_count']} measured runs "
        f"(warmup {results['warmup_wall_ms']:.3f} ms excluded)."
    )
    add("")
    add(
        f"Wall time includes process spawn; the release build itself "
        f"({results['build']['release_build_ms']:.0f} ms) is reported separately "
        f"and excluded from the headline numbers."
    )
    add("")

    add("## Memory (peak child RSS)")
    add("")
    add(
        f"- Peak child RSS: **{memory['peak_child_rss_bytes']} bytes** "
        f"across {results['run_count']} measured runs."
    )
    add(f"- Method: {memory['memory_method']}")
    add(f"- Raw unit: {memory['peak_child_rss_raw_unit']}")
    add(f"- {memory['unit_note']}")
    add("")

    add("## Recall vs `baseline_expected.json`")
    add("")
    add(
        f"**Overall recall: {recall['recall']:.4f}** "
        f"(TP {recall['true_positives']}, FN {recall['false_negatives']}, "
        f"FP {recall['false_positives']})"
    )
    add("")
    add("| rule | TP | FN | FP | recall |")
    add("| --- | --- | --- | --- | --- |")
    for rule_id, stats in recall["per_rule"].items():
        add(
            f"| {rule_id} | {stats['tp']} | {stats['false_negatives']} | "
            f"{stats['false_positives']} | {stats['recall']:.2f} |"
        )
    add("")
    if recall["mismatches"]:
        add("Mismatches (must be empty for a passing benchmark):")
        add("")
        for mismatch in recall["mismatches"]:
            add(
                f"- {mismatch['kind']}: {mismatch['file']} {mismatch['rule_id']} "
                f"expected {mismatch['expected']}, actual {mismatch['actual']}"
            )
    else:
        add("No false negatives or false positives against the baseline.")
    add("")

    add("## Determinism")
    add("")
    determinism = results["determinism"]
    add(
        f"- Two consecutive `--json` outputs byte-equal: "
        f"**{determinism['stdout_byte_equal']}**"
    )
    add(f"- SHA-256 of the probe stdout: `{determinism['sha256']}`")
    add(f"- `deterministic: {results['deterministic']}`")
    add("")

    add("## Reference figures — NOT MEASURED HERE")
    add("")
    add("`trivy` and `checkov` are **not installed** on this machine and this")
    add("harness never invokes them. The figures below are quoted from `SPEC.md`")
    add("for context only; they are reference baselines, not measurements, and no")
    add("Trivy/Checkov numbers were fabricated:")
    add("")
    add("| tool | figure | status | source |")
    add("| --- | --- | --- | --- |")
    for tool, figure in REFERENCE_FIGURES.items():
        status = "MEASURED by this harness" if figure["measured"] else "REFERENCE — not measured"
        add(f"| {tool} | {figure['value']} | {status} | {figure['source']} |")
    add("")

    add("## How to reproduce")
    add("")
    add("```bash")
    add("cd <drift-guard repo root>")
    add("python benchmarks/bench_terragoat.py            # build release + 5 runs")
    add("python benchmarks/bench_terragoat.py --runs 10   # more measured runs")
    add("python benchmarks/bench_terragoat.py --skip-build # reuse the release binary")
    add("python -m pytest benchmarks/test_bench.py -v")
    add("```")
    add("")
    add("Same inputs, fixed run order, sorted output: two consecutive runs of this")
    add("harness produce the same recall and byte-identical scan stdout.")
    add("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Harness
# ---------------------------------------------------------------------------


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="DriftGuard TerraGoat-equivalent benchmark harness (stdlib only)."
    )
    parser.add_argument(
        "--build-release",
        dest="build_release",
        action="store_true",
        default=True,
        help="build the release binary first and time the build (default: on)",
    )
    parser.add_argument(
        "--skip-build",
        dest="build_release",
        action="store_false",
        help="skip cargo build --release and reuse the existing binary",
    )
    parser.add_argument(
        "--runs",
        type=int,
        default=5,
        help="number of measured runs after one warmup run (default: 5)",
    )
    args = parser.parse_args(argv)
    if args.runs < 1:
        parser.error("--runs must be >= 1")
    return args


def scan_command(binary: Path) -> list[str]:
    return [str(binary), "scan", FIXTURE_REL, "--json"]


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    fixture_dir = REPO_ROOT / FIXTURE_REL
    if not fixture_dir.is_dir():
        print(f"error: fixture directory not found: {fixture_dir}", file=sys.stderr)
        return 2

    expected = load_baseline()
    check_baseline_keys(expected)
    baseline_keys = list(expected)
    expected_findings = sum(sum(rules.values()) for rules in expected.values())

    # --- optional release build (timed separately, never in scan numbers) ---
    release_build_ms = 0.0
    build_tail = ""
    if args.build_release:
        print(f"building release: cargo build --release --manifest-path {MANIFEST_REL}")
        build_proc = execute(["cargo", "build", "--release", "--manifest-path", MANIFEST_REL])
        release_build_ms = build_proc["wall_ms"]
        build_tail = "\n".join(build_proc["stdout"].strip().splitlines()[-3:])
        if build_proc["returncode"] != 0:
            print("error: release build failed", file=sys.stderr)
            print(build_proc["stderr"][-2000:], file=sys.stderr)
            return 2
        print(f"release build finished in {release_build_ms:.0f} ms")

    binary = REPO_ROOT / BINARY_REL
    if not binary.is_file():
        print(f"error: release binary not found: {binary}", file=sys.stderr)
        return 2

    # --- warmup (not part of the measured statistics) ---
    warmup_proc = execute(scan_command(binary))
    if warmup_proc["returncode"] != 0:
        print("error: warmup scan failed", file=sys.stderr)
        print(warmup_proc["stderr"][-2000:], file=sys.stderr)
        return 2
    try:
        warmup_findings = len(json.loads(warmup_proc["stdout"])["findings"])
    except (json.JSONDecodeError, KeyError):
        print("error: warmup scan produced non-JSON stdout", file=sys.stderr)
        return 2
    print(
        f"warmup: {warmup_proc['wall_ms']:.3f} ms, {warmup_findings} findings"
    )

    # --- measured runs (fixed order, sorted outputs) ---
    runs: list[dict[str, Any]] = []
    first_stdout = ""
    for index in range(1, args.runs + 1):
        proc = execute(scan_command(binary))
        try:
            findings = json.loads(proc["stdout"]).get("findings", [])
        except json.JSONDecodeError:
            print(f"error: run {index} produced non-JSON stdout", file=sys.stderr)
            print(proc["stderr"][-2000:], file=sys.stderr)
            return 2
        run_record = {
            "index": index,
            "wall_ms": round(proc["wall_ms"], 3),
            "findings": len(findings),
            "exit_code": proc["returncode"],
            "peak_child_rss_bytes": proc["peak_rss_bytes"],
            "stdout_sha256": hashlib.sha256(proc["stdout_bytes"]).hexdigest(),
        }
        runs.append(run_record)
        if index == 1:
            first_stdout = proc["stdout"]
        print(
            f"run {index}/{args.runs}: {proc['wall_ms']:.3f} ms, "
            f"{len(findings)} findings, exit {proc['returncode']}"
        )

    wall_values = [run["wall_ms"] for run in runs]
    timing_ms = {
        "min": round(min(wall_values), 3),
        "median": round(statistics.median(wall_values), 3),
        "max": round(max(wall_values), 3),
        "mean": round(statistics.fmean(wall_values), 3),
        "runs": args.runs,
    }

    # --- determinism probe: two consecutive scans must be byte-equal ---
    probe_a = execute(scan_command(binary))
    probe_b = execute(scan_command(binary))
    byte_equal = (
        probe_a["stdout_bytes"] == probe_b["stdout_bytes"]
        and probe_a["returncode"] == 0
        and probe_b["returncode"] == 0
    )

    # --- recall (against the first measured run; determinism probe repeats it) ---
    actual = actual_counts(first_stdout, FIXTURE_REL, baseline_keys)
    recall = compute_recall(expected, actual)

    peak_values = [run["peak_child_rss_bytes"] for run in runs]
    peak_values = [value for value in peak_values if value is not None]
    peak_bytes = max(peak_values) if peak_values else None
    raw_unit, memory_method, unit_note = rss_method_note()
    memory = {
        "peak_child_rss_bytes": peak_bytes,
        "peak_child_rss_raw_unit": raw_unit,
        "peak_child_rss_delta_bytes": (
            (peak_bytes - peak_values[0]) if len(peak_values) > 1 else 0
        ),
        "memory_method": memory_method,
        "unit_note": unit_note,
        "per_run_peak_child_rss_bytes": [
            run["peak_child_rss_bytes"] for run in runs
        ],
    }

    environment = {
        "os": f"{platform.system()} {platform.release()} {platform.version()}",
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpu": platform.processor() or "unknown",
        "python": platform.python_version(),
        "rustc": command_version(["rustc", "--version"]),
        "cargo": command_version(["cargo", "--version"]),
    }

    results: dict[str, Any] = {
        "schema": SCHEMA,
        "tool": "driftguard scan <fixture_dir> --json (release binary)",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "fixture_dir": FIXTURE_REL,
        "fixture_file_count": sum(1 for p in fixture_dir.rglob("*") if p.is_file()),
        "expected_findings": expected_findings,
        "binary": BINARY_REL,
        "build": {
            "release_build_ms": round(release_build_ms, 3),
            "built": bool(args.build_release),
            "tail": build_tail,
        },
        "warmup_wall_ms": round(warmup_proc["wall_ms"], 3),
        "run_count": args.runs,
        "runs": runs,
        "timing_ms": timing_ms,
        "memory": memory,
        "recall": recall,
        "deterministic": byte_equal,
        "determinism": {
            "consecutive_runs_compared": 2,
            "stdout_byte_equal": byte_equal,
            "sha256": hashlib.sha256(probe_a["stdout_bytes"]).hexdigest(),
        },
        "environment": environment,
        "reference_not_measured": REFERENCE_FIGURES,
    }

    RESULTS_PATH.write_text(
        json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    REPORT_PATH.write_text(render_report(results), encoding="utf-8")

    verdict = "PASS" if (recall["recall"] == 1.0 and not recall["mismatches"]) else "FAIL"
    print()
    print(
        f"min/median/max: {timing_ms['min']:.3f} / {timing_ms['median']:.3f} / "
        f"{timing_ms['max']:.3f} ms over {args.runs} runs"
    )
    if peak_bytes is not None:
        print(
            f"memory: peak child RSS {peak_bytes} bytes "
            f"({raw_unit})"
        )
    else:
        print("memory: peak child RSS unavailable on this platform")
    print(
        f"recall: {recall['recall']:.4f} (TP {recall['true_positives']}, "
        f"FN {recall['false_negatives']}, FP {recall['false_positives']})"
    )
    print(f"deterministic: {byte_equal}")
    print(f"results: {RESULTS_PATH}")
    print(f"report:  {REPORT_PATH}")
    print(f"verdict: {verdict}")
    if verdict == "FAIL":
        print("mismatches:", file=sys.stderr)
        for mismatch in recall["mismatches"]:
            print(
                f"  {mismatch['kind']}: {mismatch['file']} {mismatch['rule_id']} "
                f"expected {mismatch['expected']}, actual {mismatch['actual']}",
                file=sys.stderr,
            )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())