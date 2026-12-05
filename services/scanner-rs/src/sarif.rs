//! SARIF 2.1.0 report export.
//!
//! [`to_sarif`] converts a [`ScanResult`] into a SARIF 2.1.0 JSON value:
//! `runs[0].tool.driver.rules` carries one descriptor per [`RULE_IDS`] entry,
//! and `runs[0].results` carries one entry per finding in the findings'
//! deterministic order. A clean scan emits a single synthetic
//! `kind: "pass"` result.

use crate::model::{Finding, ScanResult, Severity};
use crate::rules::RULE_IDS;
use serde_json::{json, Value};

/// SARIF 2.1.0 JSON schema URL.
const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";

/// DriftGuard project information URI advertised by the tool driver.
const INFORMATION_URI: &str = "https://github.com/saadii09/drift-guard";

/// Per-rule catalog metadata used to build SARIF rule descriptors.
struct RuleMeta {
    /// Human-readable rule name (`shortDescription.text`).
    name: &'static str,
    /// Default rule severity, mapped to a SARIF `level`.
    severity: Severity,
    /// Remediation guidance (`fullDescription.text`); mirrors the private
    /// remediation constants in `rules.rs` verbatim.
    remediation: &'static str,
}

/// Metadata for every rule in [`RULE_IDS`] order, mirroring the rule catalog.
///
/// `rules.rs` keeps its remediation strings private, so this table repeats
/// them verbatim; the `driver_metadata_complete` test pins the table against
/// `RULE_IDS` and the documented catalog levels.
const RULE_META: [RuleMeta; 18] = [
    RuleMeta {
        name: "Public S3 Bucket",
        severity: Severity::High,
        remediation: "Set acl = \"private\"; use bucket policies for controlled access",
    },
    RuleMeta {
        name: "Public RDS Instance",
        severity: Severity::High,
        remediation: "Set publicly_accessible = false; use VPC security groups",
    },
    RuleMeta {
        name: "SSH Ingress 0.0.0.0/0",
        severity: Severity::Critical,
        remediation: "Restrict to specific CIDR or security group reference",
    },
    RuleMeta {
        name: "RDP Ingress 0.0.0.0/0",
        severity: Severity::Critical,
        remediation: "Restrict to specific CIDR or security group reference",
    },
    RuleMeta {
        name: "IAM Wildcard Action Resource",
        severity: Severity::Critical,
        remediation: "Scope Action and Resource to least privilege",
    },
    RuleMeta {
        name: "Docker USER root",
        severity: Severity::High,
        remediation: "Add USER <nonroot> after package installs",
    },
    RuleMeta {
        name: "Docker ADD Secrets",
        severity: Severity::High,
        remediation: "Use COPY with --chown; inject secrets at runtime via env/secret manager",
    },
    RuleMeta {
        name: "Unencrypted EBS Volume",
        severity: Severity::Medium,
        remediation: "Set encrypted = true; use KMS key",
    },
    RuleMeta {
        name: "Unencrypted RDS Instance",
        severity: Severity::Medium,
        remediation: "Set storage_encrypted = true; specify kms_key_id",
    },
    RuleMeta {
        name: "Public ACL S3 Bucket",
        severity: Severity::High,
        remediation: "Remove public ACL; use bucket policy",
    },
    RuleMeta {
        name: "Open Egress 0.0.0.0/0",
        severity: Severity::Medium,
        remediation: "Restrict egress to required destinations",
    },
    RuleMeta {
        name: "Secrets in user_data",
        severity: Severity::Critical,
        remediation: "Use AWS Secrets Manager / SSM Parameter Store",
    },
    RuleMeta {
        name: "Secrets in ENV",
        severity: Severity::High,
        remediation: "Use build args + runtime injection; never bake secrets",
    },
    RuleMeta {
        name: "Latest Image Tag",
        severity: Severity::Medium,
        remediation: "Pin to explicit digest or semver tag",
    },
    RuleMeta {
        name: "Privileged Dockerfile Patterns",
        severity: Severity::Medium,
        remediation: "Use multi-stage builds; drop privileges; clean apt cache",
    },
    RuleMeta {
        name: "IAM Resource Star Action Star Split",
        severity: Severity::High,
        remediation: "Scope Action to required permissions",
    },
    RuleMeta {
        name: "Unencrypted S3 Bucket",
        severity: Severity::Medium,
        remediation:
            "Add server_side_encryption_configuration with SSEAlgorithm = \"AES256\" or aws:kms",
    },
    RuleMeta {
        name: "RDS Publicly Accessible Flag",
        severity: Severity::High,
        remediation: "Set publicly_accessible = false",
    },
];

/// Map a severity to its SARIF `level`: Critical/High → "error",
/// Medium → "warning", Low → "note".
fn severity_level(severity: &Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
    }
}

/// Normalize a scan-relative file path into a SARIF artifact URI by
/// converting Windows path separators to forward slashes.
fn normalize_uri(file: &str) -> String {
    file.replace('\\', "/")
}

/// Convert one finding into a SARIF result, preserving its position in the
/// deterministic findings order.
fn finding_to_result(finding: &Finding) -> Value {
    let rule_index = RULE_IDS
        .iter()
        .position(|id| *id == finding.rule_id)
        .unwrap_or(0);
    let locations = match &finding.file {
        Some(file) => {
            // `columnKind` is a run-level property in SARIF 2.1.0 (GitHub's
            // Code Scanning uploader rejects it on `artifactLocation`), so it
            // is set once on `runs[0]` in `to_sarif`.
            let artifact_location = json!({ "uri": normalize_uri(file) });
            let physical_location = match finding.line {
                Some(line) => json!({
                    "artifactLocation": artifact_location,
                    "region": { "startLine": line },
                }),
                None => json!({ "artifactLocation": artifact_location }),
            };
            vec![json!({ "physicalLocation": physical_location })]
        }
        None => Vec::new(),
    };
    json!({
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index,
        "level": severity_level(&finding.severity),
        "kind": "fail",
        "message": { "text": finding.message },
        "locations": locations,
    })
}

/// Convert a scan result into a SARIF 2.1.0 report.
///
/// Rule descriptors follow [`RULE_IDS`] order; results preserve the findings'
/// (already deterministic) order. A clean scan emits a single synthetic
/// `kind: "pass"` result with `ruleIndex: 0` and empty `locations`, so
/// downstream consumers always see at least one result.
pub fn to_sarif(result: &ScanResult, tool_name: &str) -> Value {
    let rules: Vec<Value> = RULE_IDS
        .iter()
        .zip(RULE_META.iter())
        .map(|(id, meta)| {
            json!({
                "id": id,
                "shortDescription": { "text": meta.name },
                "fullDescription": { "text": meta.remediation },
                "defaultConfiguration": { "level": severity_level(&meta.severity) },
            })
        })
        .collect();

    let results: Vec<Value> = if result.findings.is_empty() {
        vec![json!({
            "ruleIndex": 0,
            "level": "none",
            "kind": "pass",
            "message": { "text": "No drift findings detected" },
            "locations": [],
        })]
    } else {
        result.findings.iter().map(finding_to_result).collect()
    };

    let driver = json!({
        "name": tool_name,
        "version": crate::crate_version(),
        "informationUri": INFORMATION_URI,
        "rules": rules,
    });

    json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": driver },
            "columnKind": "utf16CodeUnits",
            "results": results,
        }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A synthetic finding for mapping tests.
    fn finding(
        rule_id: &str,
        severity: Severity,
        file: Option<&str>,
        line: Option<u32>,
    ) -> Finding {
        Finding {
            rule_id: rule_id.to_string(),
            severity,
            message: format!("{rule_id} triggered"),
            resource: "resource".to_string(),
            file: file.map(str::to_string),
            line,
            remediation: "remediate".to_string(),
        }
    }

    /// A scan result carrying `findings` and a default (empty) graph.
    fn scan_result(findings: Vec<Finding>) -> ScanResult {
        ScanResult {
            findings,
            ..ScanResult::default()
        }
    }

    #[test]
    fn sarif_schema_and_version() {
        let sarif = to_sarif(&ScanResult::default(), "DriftGuard");
        assert_eq!(
            sarif["$schema"],
            json!("https://json.schemastore.org/sarif-2.1.0.json")
        );
        assert_eq!(sarif["version"], json!("2.1.0"));
    }

    #[test]
    fn driver_metadata_complete() {
        let sarif = to_sarif(&ScanResult::default(), "DriftGuard");
        let driver = &sarif["runs"][0]["tool"]["driver"];
        assert_eq!(driver["name"], json!("DriftGuard"));
        assert_eq!(driver["version"], json!(crate::crate_version()));
        assert_eq!(
            driver["informationUri"],
            json!("https://github.com/saadii09/drift-guard")
        );
        let rules = driver["rules"].as_array().expect("driver rules array");
        assert_eq!(rules.len(), 18);
        // Levels pinned to the plan's Rule Catalog, in RULE_IDS order.
        let expected_levels = [
            "error", "error", "error", "error", "error", "error", "error", "warning", "warning",
            "error", "warning", "error", "error", "warning", "warning", "error", "warning",
            "error",
        ];
        assert_eq!(expected_levels.len(), RULE_IDS.len());
        for (index, rule) in rules.iter().enumerate() {
            assert_eq!(rule["id"], json!(RULE_IDS[index]));
            let short = rule["shortDescription"]["text"]
                .as_str()
                .expect("shortDescription.text");
            let full = rule["fullDescription"]["text"]
                .as_str()
                .expect("fullDescription.text");
            assert!(!short.is_empty());
            assert!(!full.is_empty());
            assert_eq!(
                rule["defaultConfiguration"]["level"],
                json!(expected_levels[index])
            );
        }
    }

    #[test]
    fn severity_to_level_mapping() {
        let cases = [
            (Severity::Critical, "error"),
            (Severity::High, "error"),
            (Severity::Medium, "warning"),
            (Severity::Low, "note"),
        ];
        for (severity, expected_level) in cases {
            let result = scan_result(vec![finding("DG001", severity, Some("main.tf"), Some(1))]);
            let sarif = to_sarif(&result, "DriftGuard");
            assert_eq!(
                sarif["runs"][0]["results"][0]["level"],
                json!(expected_level)
            );
        }
    }

    #[test]
    fn finding_to_result_mapping() {
        let result = scan_result(vec![finding(
            "DG003",
            Severity::Critical,
            Some("main.tf"),
            Some(42),
        )]);
        let sarif = to_sarif(&result, "DriftGuard");
        let sarif_result = &sarif["runs"][0]["results"][0];
        assert_eq!(sarif_result["ruleId"], json!("DG003"));
        let expected_index = RULE_IDS
            .iter()
            .position(|id| *id == "DG003")
            .expect("DG003 in RULE_IDS");
        assert_eq!(sarif_result["ruleIndex"], json!(expected_index));
        assert_eq!(sarif_result["level"], json!("error"));
        assert_eq!(sarif_result["kind"], json!("fail"));
        assert_eq!(sarif_result["message"]["text"], json!("DG003 triggered"));
        let physical = &sarif_result["locations"][0]["physicalLocation"];
        assert_eq!(physical["artifactLocation"]["uri"], json!("main.tf"));
        assert_eq!(physical["region"]["startLine"], json!(42));
        // `columnKind` is a run-level property in SARIF 2.1.0 (GitHub's
        // uploader rejects it on `artifactLocation`).
        assert_eq!(sarif["runs"][0]["columnKind"], json!("utf16CodeUnits"));
    }

    #[test]
    fn finding_without_line_omits_region() {
        let result = scan_result(vec![finding(
            "DG005",
            Severity::Critical,
            Some("policy.json"),
            None,
        )]);
        let sarif = to_sarif(&result, "DriftGuard");
        let physical = &sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"];
        assert_eq!(physical["artifactLocation"]["uri"], json!("policy.json"));
        assert!(physical["region"].is_null());
    }

    #[test]
    fn file_uri_forward_slashed() {
        let result = scan_result(vec![finding(
            "DG001",
            Severity::High,
            Some("path\\to\\file.tf"),
            Some(1),
        )]);
        let sarif = to_sarif(&result, "DriftGuard");
        assert_eq!(
            sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
                ["uri"],
            json!("path/to/file.tf")
        );
    }

    #[test]
    fn clean_scan_emits_pass_result() {
        let sarif = to_sarif(&ScanResult::default(), "DriftGuard");
        let results = sarif["runs"][0]["results"]
            .as_array()
            .expect("results array");
        assert_eq!(results.len(), 1);
        assert_eq!(results[0]["kind"], json!("pass"));
        assert_eq!(results[0]["ruleIndex"], json!(0));
        assert_eq!(results[0]["locations"], json!([]));
    }

    #[test]
    fn results_preserve_finding_sort_order() {
        // Insertion order deliberately differs from the rules engine's
        // (rule_id, file, line, resource) sort order.
        let findings = vec![
            finding("DG017", Severity::Medium, Some("b.tf"), Some(7)),
            finding("DG001", Severity::High, Some("z.tf"), Some(2)),
            finding("DG001", Severity::High, Some("a.tf"), Some(9)),
            finding("DG001", Severity::High, Some("a.tf"), Some(3)),
        ];
        let mut result = scan_result(findings);
        result.findings.sort_by(|a, b| {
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
        let sarif = to_sarif(&result, "DriftGuard");
        let results = sarif["runs"][0]["results"]
            .as_array()
            .expect("results array");
        let keys: Vec<(&str, &str, i64)> = results
            .iter()
            .map(|sarif_result| {
                (
                    sarif_result["ruleId"].as_str().expect("ruleId"),
                    sarif_result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                        .as_str()
                        .expect("uri"),
                    sarif_result["locations"][0]["physicalLocation"]["region"]["startLine"]
                        .as_i64()
                        .expect("startLine"),
                )
            })
            .collect();
        assert_eq!(
            keys,
            vec![
                ("DG001", "a.tf", 3),
                ("DG001", "a.tf", 9),
                ("DG001", "z.tf", 2),
                ("DG017", "b.tf", 7),
            ]
        );
    }

    #[test]
    fn deterministic_serialization() {
        let result = scan_result(vec![
            finding("DG003", Severity::Critical, Some("main.tf"), Some(22)),
            finding("DG001", Severity::High, Some("main.tf"), Some(5)),
        ]);
        let first = serde_json::to_vec(&to_sarif(&result, "DriftGuard")).expect("serialize");
        let second = serde_json::to_vec(&to_sarif(&result, "DriftGuard")).expect("serialize");
        assert_eq!(first, second);
    }
}
