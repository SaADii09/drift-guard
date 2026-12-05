//! DriftGuard scanner CLI entry point.
//!
//! `driftguard scan <PATH>` walks the given file or directory, parses
//! Terraform/Dockerfile/IAM inputs through the pipeline, and prints either a
//! human summary or — with `--json` — the full `ScanResult` as pretty-printed
//! JSON. The `graph` and `sarif` subcommands land in Step 3.

use std::path::{Path, PathBuf};
use std::process;

use clap::{Parser, Subcommand};

use driftguard_scanner::api;
use driftguard_scanner::model::{ScanResult, Severity};
use driftguard_scanner::pipeline;
use driftguard_scanner::sarif::to_sarif;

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
    Sarif {
        /// File or directory to scan and export as SARIF.
        #[arg(value_name = "PATH")]
        path: PathBuf,
    },
    /// Serve the Axum HTTP API (default 0.0.0.0:8190; override with --host/--port or DRIFTGUARD_HOST/DRIFTGUARD_PORT).
    Serve {
        /// TCP port to bind. Overrides the DRIFTGUARD_PORT environment variable.
        #[arg(long)]
        port: Option<u16>,
        /// IP address to bind. Defaults to 0.0.0.0 so cloud health checks
        /// (Render, App Runner, HF) can reach the service; use 127.0.0.1 to
        /// restrict to the local machine. Overrides DRIFTGUARD_HOST.
        #[arg(long)]
        host: Option<String>,
    },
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
                process::exit(1);
            }
        },
        Some(Command::Graph) => println!("graph is not implemented until Step 3"),
        Some(Command::Sarif { path }) => match pipeline::scan_path(&path) {
            Ok(result) => {
                let sarif = to_sarif(&result, "DriftGuard");
                match serde_json::to_string_pretty(&sarif) {
                    Ok(json) => println!("{json}"),
                    Err(err) => {
                        eprintln!("driftguard: failed to serialize sarif: {err}");
                        process::exit(1);
                    }
                }
            }
            Err(err) => {
                eprintln!("driftguard: scan failed: {err}");
                process::exit(1);
            }
        },
        Some(Command::Serve { port, host }) => {
            let port = port
                .or_else(|| {
                    std::env::var("DRIFTGUARD_PORT")
                        .ok()
                        .and_then(|value| value.parse::<u16>().ok())
                })
                .unwrap_or(8190);
            let host = host
                .or_else(|| std::env::var("DRIFTGUARD_HOST").ok())
                .unwrap_or_else(|| "0.0.0.0".to_string());
            let rt = tokio::runtime::Runtime::new().expect("driftguard: tokio runtime");
            if let Err(err) = rt.block_on(serve(&host, port)) {
                eprintln!("driftguard: serve failed: {err}");
                process::exit(1);
            }
        }
        None => {
            println!("driftguard {}", driftguard_scanner::crate_version());
            println!("scaffold ready");
        }
    }
}

/// Serve the Axum HTTP API on `<host>:<port>` until a shutdown signal
/// (Ctrl-C) is received. Default host `0.0.0.0` binds every interface so
/// container/platform health checks (Render, AWS App Runner, HF Spaces) can
/// reach the API; pass `--host 127.0.0.1` to stay local-only.
async fn serve(host: &str, port: u16) -> Result<(), std::io::Error> {
    let ip: std::net::IpAddr = host.parse().map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid bind host {host:?}: expected an IP address"),
        )
    })?;
    let app = api::app();
    let addr = std::net::SocketAddr::new(ip, port);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
}

/// Wait for a Ctrl-C shutdown signal.
async fn shutdown_signal() {
    tokio::signal::ctrl_c()
        .await
        .expect("driftguard: failed to install Ctrl-C handler");
}

/// Print the scan result as pretty-printed JSON on stdout (nothing else is
/// printed, so stdout is directly machine-parseable).
fn print_json(result: &ScanResult) {
    match serde_json::to_string_pretty(result) {
        Ok(json) => println!("{json}"),
        Err(err) => {
            eprintln!("driftguard: failed to serialize scan result: {err}");
            process::exit(1);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serve_subcommand_exists() {
        let cli = Cli::try_parse_from(["driftguard", "serve"]).expect("serve must parse");
        assert!(matches!(
            cli.command,
            Some(Command::Serve {
                port: None,
                host: None
            })
        ));
    }

    #[test]
    fn serve_port_flag_parsed() {
        let cli = Cli::try_parse_from(["driftguard", "serve", "--port", "9999"])
            .expect("serve --port must parse");
        assert!(matches!(
            cli.command,
            Some(Command::Serve {
                port: Some(9999),
                host: None
            })
        ));
    }

    #[test]
    fn serve_host_flag_parsed() {
        let cli = Cli::try_parse_from(["driftguard", "serve", "--host", "127.0.0.1"])
            .expect("serve --host must parse");
        assert!(matches!(
            cli.command,
            Some(Command::Serve {
                port: None,
                host: Some(ref h)
            }) if h == "127.0.0.1"
        ));
    }

    #[test]
    fn sarif_subcommand_exists() {
        let cli = Cli::try_parse_from(["driftguard", "sarif", "tests/fixtures/mixed"])
            .expect("sarif must parse");
        assert!(matches!(cli.command, Some(Command::Sarif { .. })));
    }

    #[test]
    fn sarif_subcommand_prints_sarif_json() {
        let manifest_dir = env!("CARGO_MANIFEST_DIR");
        // `cargo test --bin` builds the test harness, not the installable
        // `driftguard` binary, so build it first so the subprocess test has a
        // real executable to run.
        let build = std::process::Command::new("cargo")
            .args([
                "build",
                "--bin",
                "driftguard",
                "--manifest-path",
                &format!("{manifest_dir}/Cargo.toml"),
            ])
            .status()
            .expect("cargo must be available to build the driftguard binary");
        assert!(build.success(), "cargo build --bin driftguard must succeed");

        let binary = format!(
            "{manifest_dir}/target/debug/driftguard{}",
            std::env::consts::EXE_SUFFIX
        );
        let fixture = format!("{manifest_dir}/tests/fixtures/mixed");
        let output = std::process::Command::new(&binary)
            .args(["sarif", &fixture])
            .current_dir(manifest_dir)
            .output()
            .expect("failed to run driftguard binary");
        assert!(
            output.status.success(),
            "sarif subcommand must exit 0; stderr: {:?}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let value: serde_json::Value =
            serde_json::from_str(&stdout).expect("sarif output must be valid JSON");
        assert_eq!(
            value["$schema"],
            "https://json.schemastore.org/sarif-2.1.0.json"
        );
        assert_eq!(value["version"], "2.1.0");
        let runs = value["runs"].as_array().expect("runs must be an array");
        assert!(!runs.is_empty(), "runs must be non-empty");
    }
}
