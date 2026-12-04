//! End-to-end CLI tests for `driftguard scan` (Step 2, Task 8).
//!
//! These tests run the real binary — cargo exposes it to integration tests
//! via `env!("CARGO_BIN_EXE_driftguard")` — against the committed fixture
//! directory `tests/fixtures/mixed`, which contains exactly three
//! vulnerabilities:
//!
//! - DG001 (High)     — public-read S3 bucket in `main.tf`
//! - DG005 (Critical) — wildcard Allow IAM statement in `policy.json`
//! - DG006 (High)     — `USER root` in `Dockerfile`
//!
//! Cargo runs integration tests with the package directory
//! (`services/scanner-rs`) as the working directory, so the relative fixture
//! path below resolves deterministically.

use std::process::Command;

use driftguard_scanner::model::{Finding, ScanResult};

/// Fixture directory, relative to the crate root (the test working dir).
const FIXTURE: &str = "tests/fixtures/mixed";

/// Run the `driftguard` binary with `scan <FIXTURE>` (plus `--json` when
/// `json` is set) and return `(exit_code, stdout, stderr)`.
fn run_scan(json: bool) -> (i32, String, String) {
    let exe = env!("CARGO_BIN_EXE_driftguard");
    let mut command = Command::new(exe);
    command.args(["scan", FIXTURE]);
    if json {
        command.arg("--json");
    }
    let output = command.output().expect("failed to spawn driftguard binary");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// The finding carrying `rule_id`, if any.
fn finding<'a>(result: &'a ScanResult, rule_id: &str) -> Option<&'a Finding> {
    result.findings.iter().find(|f| f.rule_id == rule_id)
}

#[test]
fn cli_scan_json_output() {
    let (code, stdout, stderr) = run_scan(true);
    assert_eq!(code, 0, "scan --json must exit 0; stderr: {stderr}");

    let result: ScanResult =
        serde_json::from_str(&stdout).expect("stdout must parse as ScanResult JSON");

    assert_eq!(
        result.findings.len(),
        3,
        "fixture must yield exactly the 3 catalogued findings, got: {:?}",
        result
            .findings
            .iter()
            .map(|f| f.rule_id.as_str())
            .collect::<Vec<_>>()
    );
    assert!(finding(&result, "DG001").is_some(), "missing DG001");
    assert!(finding(&result, "DG005").is_some(), "missing DG005");
    assert!(finding(&result, "DG006").is_some(), "missing DG006");

    // Findings sorted by (rule_id, file, line, resource).
    let keys: Vec<(&str, &str, u32)> = result
        .findings
        .iter()
        .map(|f| {
            (
                f.rule_id.as_str(),
                f.file.as_deref().unwrap_or(""),
                f.line.unwrap_or(0),
            )
        })
        .collect();
    let mut sorted_keys = keys.clone();
    sorted_keys.sort_unstable();
    assert_eq!(keys, sorted_keys, "findings must be sorted");

    // Blast paths present and sorted by (origin, target, length).
    assert!(
        !result.graph.shortest_blast_paths.is_empty(),
        "expected non-empty shortest_blast_paths"
    );
    let path_keys: Vec<(&str, &str, usize)> = result
        .graph
        .shortest_blast_paths
        .iter()
        .map(|p| (p.origin.as_str(), p.target.as_str(), p.length))
        .collect();
    let mut sorted_path_keys = path_keys.clone();
    sorted_path_keys.sort_unstable();
    assert_eq!(path_keys, sorted_path_keys, "blast paths must be sorted");
}

#[test]
fn cli_scan_human_summary() {
    let (code, stdout, stderr) = run_scan(false);
    assert_eq!(code, 0, "scan must exit 0; stderr: {stderr}");

    // Documented human format (see `human_summary` in src/main.rs):
    // "DriftGuard scan of <path>", "<N> findings", one "<SEVERITY>: <count>"
    // line per severity level, a "Findings:" list with one "[<rule-id>] ..."
    // block per finding, and a final "Graph: ..." line.
    assert!(
        stdout.contains("3 findings"),
        "summary must contain the total count; got:\n{stdout}"
    );
    assert!(stdout.contains("CRITICAL: 1"));
    assert!(stdout.contains("HIGH: 2"));
    assert!(stdout.contains("MEDIUM: 0"));
    assert!(stdout.contains("LOW: 0"));
    assert!(stdout.contains("Findings:"));
    assert!(
        stdout.contains("[DG001]") && stdout.contains("[DG005]") && stdout.contains("[DG006]"),
        "findings list must name every rule id; got:\n{stdout}"
    );
    assert!(
        stdout.contains("Graph:"),
        "summary must contain graph counts; got:\n{stdout}"
    );
}

#[test]
fn cli_scan_deterministic() {
    let first = run_scan(true);
    let second = run_scan(true);
    assert_eq!(first.0, 0, "first run must exit 0");
    assert_eq!(second.0, 0, "second run must exit 0");
    assert!(!first.1.is_empty(), "JSON output must not be empty");
    assert_eq!(
        first.1, second.1,
        "two runs over the same fixture must produce byte-identical JSON"
    );
}
