//! DriftGuard scanner CLI entry point.
//!
//! Step 1 scaffold: prints the crate version and a readiness line. The full
//! command surface (`scan`, `graph`, `sarif`, ...) lands in Step 2.

use clap::{Parser, Subcommand};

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
    /// Analyze IaC/Docker/IAM changes and report drift (Step 2).
    Scan,
    /// Build the resource adjacency graph (Step 2).
    Graph,
    /// Export findings as SARIF 2.1.0 (Step 2).
    Sarif,
}

fn main() {
    let cli = Cli::parse();
    if let Some(command) = cli.command {
        match command {
            Command::Scan | Command::Graph | Command::Sarif => {
                // Implemented in Step 2 (parsers + rules engine).
            }
        }
    }
    println!("driftguard {}", driftguard_scanner::crate_version());
    println!("scaffold ready");
}
