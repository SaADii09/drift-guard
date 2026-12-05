"""Pytest suite for the DriftGuard benchmark artifacts (Step 4).

Two fast, dependency-free checks:

1. `test_baseline_expected_json_is_valid` — `baseline_expected.json` parses
   and every expected rule id is inside the DG001..DG018 catalog.
2. `test_results_json_after_harness_run` — validates `results.json` shape,
   timings, memory, determinism, and recall == 1.0. The test SKIPS with a
   clear message when `results.json` is missing: the benchmark itself is
   never executed from pytest (keep the test suite fast), so run
   `python benchmarks/bench_terragoat.py` first.

Run from the repository root:  python -m pytest benchmarks/test_bench.py -v
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

BENCH_DIR = Path(__file__).resolve().parent
BASELINE_PATH = BENCH_DIR / "baseline_expected.json"
RESULTS_PATH = BENCH_DIR / "results.json"

RULE_PATTERN = re.compile(r"^DG\d{3}$")
RULE_CATALOG = tuple(f"DG{number:03}" for number in range(1, 19))


def is_catalog_rule(rule_id: str) -> bool:
    """True for exactly the 18 catalog rules DG001..DG018."""
    return bool(RULE_PATTERN.match(rule_id)) and rule_id in RULE_CATALOG

REQUIRED_RESULT_KEYS = (
    "schema",
    "tool",
    "generated_at",
    "fixture_dir",
    "fixture_file_count",
    "expected_findings",
    "binary",
    "build",
    "warmup_wall_ms",
    "run_count",
    "runs",
    "timing_ms",
    "memory",
    "recall",
    "deterministic",
    "determinism",
    "environment",
    "reference_not_measured",
)


def load_baseline() -> dict:
    return json.loads(BASELINE_PATH.read_text(encoding="utf-8"))


def test_baseline_expected_json_is_valid():
    data = load_baseline()
    entries = {key: value for key, value in data.items() if not key.startswith("_")}
    assert entries, "baseline_expected.json must list at least one fixture file"
    expected_total = 0
    for path, rules in entries.items():
        assert isinstance(rules, list), f"{path}: value must be a list"
        for entry in rules:
            assert set(entry) == {"rule_id", "count"}, (
                f"{path}: each entry needs exactly rule_id and count, got {entry}"
            )
            assert is_catalog_rule(entry["rule_id"]), (
                f"{path}: {entry['rule_id']} is outside DG001..DG018"
            )
            assert isinstance(entry["count"], int) and entry["count"] >= 1, (
                f"{path}: {entry['rule_id']} count must be a positive integer"
            )
            expected_total += entry["count"]
    assert expected_total > 0, "baseline must expect at least one finding"


def test_results_json_after_harness_run():
    if not RESULTS_PATH.exists():
        pytest.skip(
            "benchmarks/results.json not found — run "
            "`python benchmarks/bench_terragoat.py` first (the harness is not "
            "executed from pytest)"
        )
    data = json.loads(RESULTS_PATH.read_text(encoding="utf-8"))

    for key in REQUIRED_RESULT_KEYS:
        assert key in data, f"results.json missing required key {key!r}"

    # Every entry in the runs table must be a real, successful run.
    runs = data["runs"]
    assert isinstance(runs, list) and len(runs) == data["run_count"]
    for run in runs:
        assert run["exit_code"] == 0, f"run {run['index']} exited non-zero"
        assert run["wall_ms"] > 0, f"run {run['index']} recorded no wall time"
        assert run["findings"] > 0, f"run {run['index']} found nothing"
        assert run["peak_child_rss_bytes"] is not None, (
            f"run {run['index']} recorded no child RSS sample"
        )
        assert run["peak_child_rss_bytes"] > 0, (
            f"run {run['index']} recorded a non-positive child RSS"
        )

    # Timings must agree with the recorded runs.
    wall_values = [run["wall_ms"] for run in runs]
    timing = data["timing_ms"]
    assert timing["min"] == min(wall_values)
    assert timing["max"] == max(wall_values)
    assert timing["min"] <= timing["median"] <= timing["max"]

    # Findings count must match the baseline's expected total.
    baseline = load_baseline()
    expected_total = 0
    for path, rules in baseline.items():
        if path.startswith("_"):
            continue
        for entry in rules:
            expected_total += entry["count"]
    for run in runs:
        assert run["findings"] == expected_total, (
            f"run {run['index']} found {run['findings']} findings, "
            f"baseline expects {expected_total}"
        )

    # Memory figure must be explicit about its unit and method.
    memory = data["memory"]
    assert memory["peak_child_rss_bytes"] is not None
    assert memory["peak_child_rss_bytes"] > 0
    assert memory["peak_child_rss_raw_unit"], "memory unit must be labelled"
    assert memory["memory_method"], "memory method must be recorded"
    assert "bytes" in memory["unit_note"].lower()

    # Determinism: two consecutive scans produced byte-equal JSON.
    assert data["deterministic"] is True
    assert data["determinism"]["stdout_byte_equal"] is True

    # Recall must be perfect, with no mismatches of any kind.
    recall = data["recall"]
    assert recall["recall"] == 1.0, (
        f"recall {recall['recall']} with mismatches: {recall['mismatches']}"
    )
    assert recall["false_negatives"] == 0
    assert recall["false_positives"] == 0
    assert recall["mismatches"] == []
    assert recall["true_positives"] == expected_total
    for rule_id, stats in recall["per_rule"].items():
        assert is_catalog_rule(rule_id), f"unexpected rule id {rule_id}"
        assert stats["recall"] == 1.0, f"{rule_id} recall is {stats['recall']}"
        assert stats["false_negatives"] == 0
        assert stats["false_positives"] == 0

    # Environment block must be populated (OS, rustc, cpu, timestamp).
    environment = data["environment"]
    for key in ("os", "platform", "cpu", "python", "rustc", "cargo"):
        assert environment.get(key), f"environment.{key} is missing"
    assert data["generated_at"], "results.json has no timestamp"

    # Reference figures must stay labelled as not measured.
    reference = data["reference_not_measured"]
    assert reference["trivy"]["measured"] is False
    assert reference["checkov"]["measured"] is False