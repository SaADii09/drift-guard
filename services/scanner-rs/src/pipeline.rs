/// Pipeline that orchestrates parsing, rule evaluation, and graph building.
use std::path::Path;

use crate::model::{ScanError, ScanResult};

/// Scan a file or directory and produce a `ScanResult`.
///
/// Currently a stub that returns an empty `ScanResult`. Task 8 implements
/// the full walk/dispatch/evaluate pipeline.
pub fn scan_path(_path: &Path) -> Result<ScanResult, ScanError> {
    Ok(ScanResult::default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ScanResult;

    #[test]
    fn scan_empty_dir_returns_empty_result() {
        let tmpDir = std::env::temp_dir().join("driftguard_test_");
        std::fs::create_dir_all(&tmpDir).expect("failed to create temp dir");
        let result = scan_path(&tmpDir);
        assert!(result.is_ok());
        let scan_result = result.unwrap();
        assert!(scan_result.findings.is_empty());
        assert!(scan_result.graph.nodes.is_empty());
        assert!(scan_result.graph.edges.is_empty());
        assert!(scan_result.graph.shortest_blast_paths.is_empty());
        let _ = std::fs::remove_dir_all(tmpDir);
    }
}
