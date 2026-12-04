//! Core data types and error definitions for the DriftGuard scanner.

#![allow(unused_imports)]

use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;

///// Severity of a finding, ordered Critical > High > Medium > Low.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Eq)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

impl PartialOrd for Severity {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Severity {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // Order by severity: Critical > High > Medium > Low
        // Use reverse indices so that higher severity = greater ordinal value
        let ordering: &std::cmp::Ordering = &match (self, other) {
            (Severity::Critical, Severity::Critical) => std::cmp::Ordering::Equal,
            (Severity::Critical, _) => std::cmp::Ordering::Greater,
            (_, Severity::Critical) => std::cmp::Ordering::Less,
            (Severity::High, Severity::High) => std::cmp::Ordering::Equal,
            (Severity::High, Severity::Medium) => std::cmp::Ordering::Greater,
            (Severity::Medium, Severity::High) => std::cmp::Ordering::Less,
            (Severity::Medium, Severity::Medium) => std::cmp::Ordering::Equal,
            (Severity::Low, Severity::Low) => std::cmp::Ordering::Equal,
            (Severity::Medium, Severity::Low) => std::cmp::Ordering::Greater,
            (Severity::Low, Severity::Medium) => std::cmp::Ordering::Less,
            (Severity::High, Severity::Low) => std::cmp::Ordering::Greater,
            (Severity::Low, Severity::High) => std::cmp::Ordering::Less,
        };
        *ordering
    }
}

/// A security finding / drift detection result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub message: String,
    pub resource: String,
    pub file: Option<String>,
    pub line: Option<u32>,
    pub remediation: String,
}

/// Location of a finding within a source file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FileLocation {
    pub file: String,
    pub line: u32,
}

/// A resource address in IaC (e.g. `aws_s3_bucket.bucket`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResourceAddress(pub String);

impl fmt::Display for ResourceAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl AsRef<str> for ResourceAddress {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<String> for ResourceAddress {
    fn from(s: String) -> Self {
        ResourceAddress(s)
    }
}

impl From<&str> for ResourceAddress {
    fn from(s: &str) -> Self {
        ResourceAddress(s.to_string())
    }
}

/// Nodes and edges describing the resource dependency graph, plus shortest
/// blast-radius paths between origins and targets.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct GraphData {
    pub nodes: Vec<Node>,
    pub edges: Vec<Edge>,
    pub shortest_blast_paths: Vec<BlastPath>,
}

/// A node in the resource adjacency graph.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub address: ResourceAddress,
    pub resource_type: String,
}

/// An edge connecting two graph nodes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Edge {
    pub from: String,
    pub to: String,
    pub kind: EdgeKind,
}

/// Kinds of edges in the resource graph.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum EdgeKind {
    Ref,
    Containment,
}

/// A shortest-blast-path chain from an origin to a target.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlastPath {
    pub origin: String,
    pub target: String,
    pub hops: Vec<String>,
    pub length: usize,
}

/// The result of a scan, containing all findings and the resource graph.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct ScanResult {
    pub findings: Vec<Finding>,
    pub graph: GraphData,
}

/// Errors that can occur during scanning.
#[derive(thiserror::Error, Debug)]
pub enum ScanError {
    #[error("parse error in {file}:{line}: {msg}")]
    Parse {
        file: String,
        line: u32,
        msg: String,
    },
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("utf8 error: {0}")]
    Utf8(#[from] std::str::Utf8Error),
}

/// A resource descriptor for parsed IaC resources.
///
/// Variants are refined by later tasks; keep it simple for the foundation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Resource {
    /// Terraform resource.
    Terraform {
        address: ResourceAddress,
        resource_type: String,
        attributes: serde_json::Value,
        location: FileLocation,
    },
    /// Dockerfile instruction.
    Docker {
        address: ResourceAddress,
        instruction: String,
        args: String,
        location: FileLocation,
    },
    /// IAM policy statement.
    Iam {
        address: ResourceAddress,
        statement: serde_json::Value,
        location: FileLocation,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_ordering() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::High > Severity::Medium);
        assert!(Severity::Medium > Severity::Low);
    }

    #[test]
    fn finding_serialization_roundtrip() {
        let finding = Finding {
            rule_id: "DG001".into(),
            severity: Severity::High,
            message: "test message".to_string(),
            resource: "aws_s3_bucket.my_bucket".into(),
            file: Some("main.tf".into()),
            line: Some(42),
            remediation: "set acl to private".to_string(),
        };
        let json = serde_json::to_string(&finding).unwrap();
        let deserialized: Finding = serde_json::from_str(&json).unwrap();
        assert_eq!(finding, deserialized);
    }

    #[test]
    fn scan_error_display() {
        let err = ScanError::Parse {
            file: "main.tf".into(),
            line: 3,
            msg: "boom".into(),
        };
        let msg = err.to_string();
        assert!(msg.contains("main.tf"));
        assert!(msg.contains("3"));
        assert!(msg.contains("boom"));
    }
}
