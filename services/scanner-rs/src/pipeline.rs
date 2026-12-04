//! Pipeline that orchestrates parsing, rule evaluation, and graph building.
//!
//! [`scan_path`] walks a file or directory, dispatches each file to its
//! parser by name/extension, feeds the parsed input to the rules engine,
//! merges and sorts the findings, and builds the blast-radius graph.

use std::path::Path;

use crate::dockerfile::{self, DockerInstruction};
use crate::graph;
use crate::hcl::{self, ResourceBlock};
use crate::iam::{self, IamStatement};
use crate::model::{Finding, ScanError, ScanResult};
use crate::rules;

/// Scan a file or directory and produce a [`ScanResult`].
///
/// # Dispatch
///
/// A path that is a file is classified by its file name alone; a directory is
/// walked recursively (`std::fs::read_dir`, entries sorted by file name at
/// each level, so the walk order is fully deterministic) and every file is
/// classified the same way:
///
/// - `*.tf` / `*.tfvars` (case-insensitive) → [`hcl::parse_hcl`].
/// - A file named `Dockerfile` or `dockerfile`, or with a `Dockerfile.` /
///   `dockerfile.` prefixed name such as `Dockerfile.prod` (case-insensitive
///   on the `dockerfile` stem; a documented choice) →
///   [`dockerfile::parse_dockerfile_bytes`].
/// - `*.json` → offered to [`iam::parse_iam_policy`].
/// - Anything else (including files whose path is not valid UTF-8) is
///   skipped.
///
/// # Error policy
///
/// - A nonexistent path fails at the first `std::fs` call with
///   [`ScanError::Io`], which propagates.
/// - `.tf` and Dockerfile parse failures ([`ScanError::Parse`] /
///   [`ScanError::Utf8`]) propagate: a broken Terraform file or Dockerfile is
///   a real input error the caller must see.
/// - A `.json` file whose IAM parse fails with [`ScanError::Parse`] is
///   skipped silently — not every `.json` file is an IAM policy (package
///   manifests, tooling configs, ...), so a non-policy JSON file is expected,
///   not an error. UTF-8 failures in `.json` files still propagate.
/// - Directory entries that are neither regular files nor directories
///   (symlinks, sockets, ...) are skipped: symlinked directories are not
///   followed (cycle safety) and broken links do not abort the scan.
///
/// # Aggregation
///
/// - All parsed [`ResourceBlock`]s (from every file) feed a single
///   [`rules::evaluate_terraform`] call.
/// - Each parsed IAM policy feeds [`rules::evaluate_iam`] with its source
///   path (per-statement-group file attribution).
/// - Each parsed Dockerfile feeds [`rules::evaluate_dockerfile`] with its
///   source path (per-instruction-group file attribution).
///
/// Findings are merged and sorted by `(rule_id, file, line, resource)` (the
/// same total order the evaluators use; missing file/line sort first), then
/// [`graph::build_graph`] produces the graph, including
/// `shortest_blast_paths`.
pub fn scan_path(path: &Path) -> Result<ScanResult, ScanError> {
    let mut collected = Collected::default();
    collected.visit_path(path)?;

    // Terraform rules run once over every resource block from every file.
    let mut findings = rules::evaluate_terraform(&collected.blocks);

    // IAM and Dockerfile rules run per source file so each finding group
    // carries its source path.
    for (file, statements) in &collected.iam_policies {
        findings.extend(rules::evaluate_iam(statements, file));
    }
    for (file, instructions) in &collected.dockerfiles {
        findings.extend(rules::evaluate_dockerfile(instructions, file));
    }

    sort_findings(&mut findings);

    let graph = graph::build_graph(&collected.blocks, &findings);

    Ok(ScanResult { findings, graph })
}

/// Everything collected during the file walk, before evaluation.
#[derive(Default)]
struct Collected {
    /// All Terraform resource blocks, in walk order (the evaluator sorts).
    blocks: Vec<ResourceBlock>,
    /// Per-IAM-policy statements, with the source path.
    iam_policies: Vec<(String, Vec<IamStatement>)>,
    /// Per-Dockerfile instructions, with the source path.
    dockerfiles: Vec<(String, Vec<DockerInstruction>)>,
}

/// How a file is dispatched by [`classify`].
enum FileKind {
    /// `*.tf` / `*.tfvars` → HCL parser.
    Terraform,
    /// `Dockerfile`, `dockerfile`, `Dockerfile.prod`, ... → Dockerfile parser.
    Dockerfile,
    /// `*.json` → IAM policy parser (best effort).
    IamJson,
    /// No recognized name/extension → skipped.
    Other,
}

/// Classify a file by its name (case-insensitive).
fn classify(file_name: &str) -> FileKind {
    let lower = file_name.to_ascii_lowercase();
    if lower.ends_with(".tf") || lower.ends_with(".tfvars") {
        FileKind::Terraform
    } else if lower == "dockerfile" || lower.starts_with("dockerfile.") {
        FileKind::Dockerfile
    } else if lower.ends_with(".json") {
        FileKind::IamJson
    } else {
        FileKind::Other
    }
}

impl Collected {
    /// Visit a file or directory, recursing into directories.
    fn visit_path(&mut self, path: &Path) -> Result<(), ScanError> {
        let metadata = std::fs::metadata(path)?;
        if metadata.is_dir() {
            self.visit_dir(path)
        } else {
            self.visit_file(path)
        }
    }

    /// Visit a directory: children sorted by file name at each level, so the
    /// walk order is deterministic regardless of `read_dir` order.
    fn visit_dir(&mut self, path: &Path) -> Result<(), ScanError> {
        let mut entries: Vec<std::fs::DirEntry> =
            std::fs::read_dir(path)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let file_type = entry.file_type()?;
            let child = entry.path();
            if file_type.is_dir() {
                self.visit_dir(&child)?;
            } else if file_type.is_file() {
                self.visit_file(&child)?;
            }
            // Symlinks and other non-regular entries are skipped (see module
            // error policy above).
        }
        Ok(())
    }

    /// Parse one file according to its classification.
    fn visit_file(&mut self, path: &Path) -> Result<(), ScanError> {
        // Files whose path is not valid UTF-8 are skipped: findings key on
        // the file path string, and the parsers require `&str` paths.
        let Some(path_str) = path.to_str() else {
            return Ok(());
        };
        let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
            return Ok(());
        };
        match classify(file_name) {
            FileKind::Terraform => {
                let input = read_utf8(path)?;
                let document = hcl::parse_hcl(&input, path_str)?;
                self.blocks.extend(document.resources);
            }
            FileKind::Dockerfile => {
                let bytes = std::fs::read(path)?;
                let document = dockerfile::parse_dockerfile_bytes(&bytes, path_str)?;
                self.dockerfiles
                    .push((path_str.to_string(), document.instructions));
            }
            FileKind::IamJson => {
                let input = read_utf8(path)?;
                match iam::parse_iam_policy(&input, path_str) {
                    Ok(document) => {
                        self.iam_policies
                            .push((path_str.to_string(), document.statements));
                    }
                    // Not every .json file is an IAM policy: skip silently.
                    Err(ScanError::Parse { .. }) => {}
                    Err(err) => return Err(err),
                }
            }
            FileKind::Other => {}
        }
        Ok(())
    }
}

/// Read a file as UTF-8 text; UTF-8 failures propagate as [`ScanError::Utf8`].
fn read_utf8(path: &Path) -> Result<String, ScanError> {
    let bytes = std::fs::read(path)?;
    String::from_utf8(bytes).map_err(|err| ScanError::Utf8(err.utf8_error()))
}

/// Sort findings by `(rule_id, file, line, resource)`; missing file/line sort
/// first — the same total order the rule evaluators apply, so merging the
/// per-file result vectors keeps one deterministic global order.
fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        a.rule_id
            .cmp(&b.rule_id)
            .then_with(|| {
                a.file
                    .as_deref()
                    .unwrap_or("")
                    .cmp(b.file.as_deref().unwrap_or(""))
            })
            .then_with(|| a.line.unwrap_or(0).cmp(&b.line.unwrap_or(0)))
            .then_with(|| a.resource.cmp(&b.resource))
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Severity;

    /// Create a fresh, uniquely named directory under the system temp dir so
    /// consecutive (or parallel) runs never observe each other's leftovers.
    fn unique_temp_dir(prefix: &str) -> std::path::PathBuf {
        let unique = format!(
            "{prefix}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0),
        );
        let dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&dir).expect("failed to create temp dir");
        dir
    }

    /// Rule IDs of a scan result, in output order.
    fn rule_ids(result: &ScanResult) -> Vec<&str> {
        result
            .findings
            .iter()
            .map(|finding| finding.rule_id.as_str())
            .collect()
    }

    #[test]
    fn scan_empty_dir_returns_empty_result() {
        let tmp_dir = unique_temp_dir("driftguard_pipeline_empty");
        let result = scan_path(&tmp_dir);
        assert!(result.is_ok());
        let scan_result = result.unwrap();
        assert!(scan_result.findings.is_empty());
        assert!(scan_result.graph.nodes.is_empty());
        assert!(scan_result.graph.edges.is_empty());
        assert!(scan_result.graph.shortest_blast_paths.is_empty());
        let _ = std::fs::remove_dir_all(tmp_dir);
    }

    #[test]
    fn scan_mixed_fixture_dir() {
        let root = unique_temp_dir("driftguard_pipeline_mixed");
        // Minimal mixed tree: exactly one vulnerability per file (DG001 /
        // DG005 / DG006). The Terraform file carries SSE configuration so
        // DG017 stays quiet, and benign VPC/subnet resources plus a
        // subnet_id reference so the graph has 3+ connected nodes and the
        // DG001 origin produces non-empty blast paths.
        std::fs::write(
            root.join("main.tf"),
            r#"resource "aws_s3_bucket" "b" {
  acl       = "public-read"
  subnet_id = "aws_subnet.net.id"

  server_side_encryption_configuration {
    rule {
      apply_server_side_encryption_by_default {
        sse_algorithm = "AES256"
      }
    }
  }
}

resource "aws_subnet" "net" {
  cidr_block = "10.0.1.0/24"
  vpc_id     = "aws_vpc.main.id"
}

resource "aws_vpc" "main" {
  cidr_block = "10.0.0.0/16"
}
"#,
        )
        .expect("write main.tf");
        std::fs::write(
            root.join("Dockerfile"),
            "FROM ubuntu:20.04\nUSER root\nCMD [\"bash\"]\n",
        )
        .expect("write Dockerfile");
        std::fs::write(
            root.join("policy.json"),
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}"#,
        )
        .expect("write policy.json");

        let result = scan_path(&root).expect("scan must succeed");

        assert_eq!(
            rule_ids(&result),
            vec!["DG001", "DG005", "DG006"],
            "expected exactly the three catalogued findings, sorted"
        );
        let severity_of = |rule_id: &str| {
            &result
                .findings
                .iter()
                .find(|finding| finding.rule_id == rule_id)
                .expect("rule id present")
                .severity
        };
        assert_eq!(severity_of("DG001"), &Severity::High);
        assert_eq!(severity_of("DG005"), &Severity::Critical);
        assert_eq!(severity_of("DG006"), &Severity::High);

        // Findings sorted by (rule_id, file, line, resource).
        let keys: Vec<(&str, &str, u32)> = result
            .findings
            .iter()
            .map(|finding| {
                (
                    finding.rule_id.as_str(),
                    finding.file.as_deref().unwrap_or(""),
                    finding.line.unwrap_or(0),
                )
            })
            .collect();
        let mut sorted_keys = keys.clone();
        sorted_keys.sort_unstable();
        assert_eq!(keys, sorted_keys, "findings must be sorted");

        // Graph: 3 Terraform resources -> 3 nodes; blast paths from the
        // DG001 origin exist and are sorted by (origin, target, length).
        assert!(
            result.graph.nodes.len() >= 3,
            "expected >= 3 graph nodes, got {}",
            result.graph.nodes.len()
        );
        assert!(
            !result.graph.shortest_blast_paths.is_empty(),
            "expected non-empty shortest_blast_paths"
        );
        let path_keys: Vec<(&str, &str, usize)> = result
            .graph
            .shortest_blast_paths
            .iter()
            .map(|path| (path.origin.as_str(), path.target.as_str(), path.length))
            .collect();
        let mut sorted_path_keys = path_keys.clone();
        sorted_path_keys.sort_unstable();
        assert_eq!(path_keys, sorted_path_keys, "blast paths must be sorted");

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn scan_nonexistent_path_returns_io_error() {
        let result = scan_path(Path::new("C:/definitely/not/here/driftguard"));
        assert!(
            matches!(result, Err(ScanError::Io(_))),
            "nonexistent path must yield ScanError::Io, got {result:?}"
        );
    }

    #[test]
    fn scan_file_not_dir() {
        let root = unique_temp_dir("driftguard_pipeline_single_file");
        std::fs::write(
            root.join("single.tf"),
            "resource \"aws_s3_bucket\" \"b\" {\n  acl = \"public-read\"\n}\n",
        )
        .expect("write single.tf");
        // A sibling that must NOT be scanned when a file path is given.
        std::fs::write(root.join("Dockerfile"), "FROM alpine\nUSER root\n")
            .expect("write Dockerfile");

        let single = root.join("single.tf");
        let result = scan_path(&single).expect("scan must succeed");

        let ids = rule_ids(&result);
        assert!(
            ids.contains(&"DG001"),
            "the .tf file must be scanned by extension: {ids:?}"
        );
        assert!(
            !ids.contains(&"DG006"),
            "the sibling Dockerfile must not be scanned: {ids:?}"
        );
        // DG017 also fires on the bare public bucket (no SSE config), so the
        // single file yields exactly DG001 + DG017.
        assert_eq!(ids.len(), 2, "expected only DG001+DG017, got {ids:?}");
        assert_eq!(result.graph.nodes.len(), 1);
        assert_eq!(
            result.findings[0].file.as_deref(),
            single.to_str(),
            "findings must carry the scanned file path"
        );

        let _ = std::fs::remove_dir_all(root);
    }
}
