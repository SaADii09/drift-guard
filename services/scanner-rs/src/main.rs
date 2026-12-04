//! DriftGuard scanner CLI entry point.
//!
//! `driftguard scan <PATH>` walks the given file or directory, parses
//! Terraform/Dockerfile/IAM inputs through the pipeline, and prints either a
//! human summary or — with `--json` — the full `ScanResult` as pretty-printed
//! JSON. The `graph` and `sarif` subcommands land in Step 3.

use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};

use driftguard_scanner::model::{ScanResult, Severity};
use driftguard_scanner::pipeline;

/// DriftGuard CLI — blast-radius analysis for IaC, Docker, and IAM changes.
#[derive(Debug, Parser)]
#[command(name = "driftguard", version, about, long_about = None)]
struct Cli {
    /// The subcommand to run. Defaults to reporting scaffold readiness.
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Analyze IaC/Docker/IAM changes and report drift.
    Scan {
        /// File or directory to scan.
        #[arg(value_name = "PATH")]
        path: PathBuf,
        /// Print the full ScanResult as pretty-printed JSON.
        #[arg(long)]
        json: bool,
    },
    /// Build the resource adjacency graph (Step 3).
    Graph,
    /// Export findings as SARIF 2.1.0 (Step 3).
    Sarif,
}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Some(Command::Scan { path, json }) => match pipeline::scan_path(&path) {
            Ok(result) => {
                if json {
                    print_json(&result);
                } else {
                    println!("{}", human_summary(&result, &path));
                }
            }
            Err(err) => {
                eprintln!("driftguard: scan failed: {err}");
                std::process::exit(1);
            }
        },
        Some(Command::Graph) => println!("graph is not implemented until Step 3"),
        Some(Command::Sarif) => println!("sarif is not implemented until Step 3"),
        None => {
            println!("driftguard {}", driftguard_scanner::crate_version());
            println!("scaffold ready");
        }
    }
}

/// Print the scan result as pretty-printed JSON on stdout (nothing else is
/// printed, so stdout is directly machine-parseable).
fn print_json(result: &ScanResult) {
    match serde_json::to_string_pretty(result) {
        Ok(json) => println!("{json}"),
        Err(err) => {
            eprintln!("driftguard: failed to serialize scan result: {err}");
            std::process::exit(1);
        }
    }
}

/// Build the human-readable scan summary.
///
/// Exact, stable format (asserted by `tests/integration_scan.rs`):
///
/// ```text
/// DriftGuard scan of <path>
/// <N> findings
///
/// CRITICAL: <n>
/// HIGH: <n>
/// MEDIUM: <n>
/// LOW: <n>
///
/// Findings:
///   [<rule_id>] <SEVERITY> <file>[:<line>] <resource>
///     <message>
///     remediation: <remediation>
///
/// Graph: <nodes> nodes, <edges> edges, <paths> blast paths
/// ```
///
/// Findings with no line information print the file path alone. The `N
/// findings` line reads `0 findings` / `1 findings` / `2 findings` (never
/// pluralized differently).
fn human_summary(result: &ScanResult, path: &Path) -> String {
    let mut out = String::new();
    out.push_str(&format!("DriftGuard scan of {}\n", path.display()));
    out.push_str(&format!("{} findings\n", result.findings.len()));
    out.push('\n');
    for (label, severity) in [
        ("CRITICAL", Severity::Critical),
        ("HIGH", Severity::High),
        ("MEDIUM", Severity::Medium),
        ("LOW", Severity::Low),
    ] {
        let count = result
            .findings
            .iter()
            .filter(|finding| finding.severity == severity)
            .count();
        out.push_str(&format!("{label}: {count}\n"));
    }
    out.push_str("\nFindings:\n");
    for finding in &result.findings {
        let file = finding.file.as_deref().unwrap_or("?");
        let location = match finding.line {
            Some(line) => format!("{file}:{line}"),
            None => file.to_string(),
        };
        out.push_str(&format!(
            "  [{}] {} {} {}\n    {}\n    remediation: {}\n",
            finding.rule_id,
            severity_label(&finding.severity),
            location,
            finding.resource,
            finding.message,
            finding.remediation,
        ));
    }
    out.push_str(&format!(
        "\nGraph: {} nodes, {} edges, {} blast paths\n",
        result.graph.nodes.len(),
        result.graph.edges.len(),
        result.graph.shortest_blast_paths.len(),
    ));
    out
}

/// Uppercase display label of a severity.
fn severity_label(severity: &Severity) -> &'static str {
    match severity {
        Severity::Critical => "CRITICAL",
        Severity::High => "HIGH",
        Severity::Medium => "MEDIUM",
        Severity::Low => "LOW",
    }
}
