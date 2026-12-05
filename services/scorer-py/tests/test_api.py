"""API tests for ``POST /score/findings`` and ``GET /health``.

The suite runs with the scorer forced into ``mode="offline"`` (fixtures only)
so every test is deterministic with NO network access.
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)

# A payload in the shape services/scanner-rs emits (extra fields are ignored),
# carrying vulnerability ids so the enrichment path is exercised.
FINDING_LOG4SHELL = {
    "rule_id": "DG0100",
    "severity": "Critical",
    "message": "log4j-core pulled in at a version affected by CVE-2021-44228",
    "resource": "aws_batch_job_definition.job",
    "file": "main.tf",
    "line": 42,
    "remediation": "pin org.apache.logging.log4j:log4j-core >= 2.17.1",
    "vuln_ids": ["CVE-2021-44228"],
}

FINDING_PUBLIC_BUCKET = {
    "rule_id": "DG0002",
    "severity": "High",
    "message": "S3 bucket is publicly readable",
    "resource": "aws_s3_bucket.data",
    "file": "main.tf",
    "line": 8,
    "remediation": "block public access",
}

FINDING_UNKNOWN_VULN = {
    "rule_id": "DG0101",
    "severity": "Medium",
    "message": "dependency flagged by the scanner",
    "resource": "aws_lambda_function.fn",
    "vuln_ids": ["CVE-9999-0001"],
}


def _score(*findings: dict, mode: str = "offline"):
    body = {"findings": list(findings), "mode": mode}
    return client.post("/score/findings", json=body)


def test_health_still_returns_ok() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": "driftguard-scorer",
        "version": "0.1.0",
    }


def test_score_findings_happy_path_offline_mode() -> None:
    response = _score(FINDING_LOG4SHELL, FINDING_PUBLIC_BUCKET)
    assert response.status_code == 200
    body = response.json()

    assert body["scored_count"] == 2
    assert body["mode_used"] == "offline"
    # Offline fixture values were used, so the snapshot label is present.
    assert "offline fixture snapshot" in body["snapshot_note"]

    first, second = body["findings"]
    # Input order is preserved (no sorting).
    assert first["rule_id"] == "DG0100"
    assert second["rule_id"] == "DG0002"

    # Distinct severities with distinct signals -> distinct scores.
    assert first["composite_risk_score"] != second["composite_risk_score"]
    assert first["composite_risk_score"] == 100          # 90 + round(.94*20) + 10
    assert first["risk_band"] == "critical"
    assert second["composite_risk_score"] == 75          # severity base only
    assert second["risk_band"] == "high"

    # Enrichment markers.
    assert first["enrichment_source"] == "offline_fixture"
    assert first["exploit_probability"] == pytest.approx(0.94)
    assert first["osv_exploit_status"] == "known_exploited"
    assert second["enrichment_source"] == "none"         # no vuln_ids on this finding
    assert second["exploit_probability"] is None
    assert second["osv_exploit_status"] is None

    # Scanner input fields are echoed back unchanged.
    assert first["resource"] == FINDING_LOG4SHELL["resource"]
    assert first["file"] == "main.tf"
    assert first["line"] == 42
    assert first["remediation"] == FINDING_LOG4SHELL["remediation"]


def test_offline_mode_responses_are_byte_equal_for_identical_input() -> None:
    first = _score(FINDING_LOG4SHELL, FINDING_UNKNOWN_VULN)
    second = _score(FINDING_LOG4SHELL, FINDING_UNKNOWN_VULN)
    assert first.status_code == second.status_code == 200
    assert first.content == second.content
    assert json.dumps(first.json(), sort_keys=False) == json.dumps(
        second.json(), sort_keys=False
    )


def test_unknown_vuln_id_is_null_not_fabricated() -> None:
    response = _score(FINDING_UNKNOWN_VULN)
    assert response.status_code == 200
    finding = response.json()["findings"][0]
    assert finding["exploit_probability"] is None
    assert finding["osv_exploit_status"] == "unknown"
    assert finding["enrichment_source"] == "offline_fixture"
    assert finding["composite_risk_score"] == 50          # severity base only
    assert finding["risk_band"] == "medium"


def test_finding_without_vuln_ids_scores_on_severity_alone() -> None:
    response = _score(FINDING_PUBLIC_BUCKET)
    assert response.status_code == 200
    finding = response.json()["findings"][0]
    assert finding["composite_risk_score"] == 75
    assert finding["enrichment_source"] == "none"
    # Nothing was invented: both enrichment signals stay null.
    assert finding["exploit_probability"] is None
    assert finding["osv_exploit_status"] is None
    # No fixture values were used, so no snapshot label is attached.
    assert response.json()["snapshot_note"] is None


def test_empty_findings_list_is_a_422() -> None:
    response = client.post("/score/findings", json={"findings": [], "mode": "offline"})
    assert response.status_code == 422
    detail = json.dumps(response.json())
    assert "at least 1 item" in detail


def test_malformed_body_is_a_422() -> None:
    response = client.post("/score/findings", json={"findings": "notalist"})
    assert response.status_code == 422


def test_missing_required_field_is_a_422() -> None:
    broken = {k: v for k, v in FINDING_LOG4SHELL.items() if k != "rule_id"}
    response = client.post("/score/findings", json={"findings": [broken]})
    assert response.status_code == 422
    assert "rule_id" in json.dumps(response.json())


def test_unknown_severity_is_a_422() -> None:
    payload = dict(FINDING_PUBLIC_BUCKET, severity="Sev-1")
    response = client.post(
        "/score/findings", json={"findings": [payload], "mode": "offline"}
    )
    assert response.status_code == 422
    assert "unknown severity" in json.dumps(response.json())


def test_unknown_mode_is_a_422() -> None:
    response = client.post(
        "/score/findings", json={"findings": [FINDING_PUBLIC_BUCKET], "mode": "satellite"}
    )
    assert response.status_code == 422
    assert "unknown mode" in json.dumps(response.json())


def test_severity_is_normalized_case_insensitively() -> None:
    payload = dict(FINDING_PUBLIC_BUCKET, severity="critical")
    response = _score(payload)
    assert response.status_code == 200
    assert response.json()["findings"][0]["severity"] == "Critical"


def test_online_mode_answers_503_when_upstream_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import httpx

    async def fail_get(self, url, **kwargs):  # type: ignore[no-untyped-def]
        raise httpx.ConnectError("offline", request=httpx.Request("GET", str(url)))

    monkeypatch.setattr(httpx.AsyncClient, "get", fail_get)
    monkeypatch.setattr(httpx.AsyncClient, "post", fail_get)

    response = client.post(
        "/score/findings", json={"findings": [FINDING_LOG4SHELL], "mode": "online"}
    )
    assert response.status_code == 503
    assert "unavailable" in json.dumps(response.json())


def test_vuln_ids_are_normalized_and_echoed() -> None:
    payload = dict(
        FINDING_PUBLIC_BUCKET, vuln_ids=[" cve-2021-44228 ", "CVE-2021-44228", ""]
    )
    response = _score(payload)
    assert response.status_code == 200
    finding = response.json()["findings"][0]
    assert finding["vuln_ids"] == ["CVE-2021-44228"]
    assert finding["exploit_probability"] == pytest.approx(0.94)


def test_response_matches_the_documented_schema() -> None:
    response = _score(FINDING_LOG4SHELL)
    assert response.status_code == 200
    body = response.json()
    assert set(body) == {"findings", "scored_count", "mode_used", "snapshot_note"}
    assert set(body["findings"][0]) == {
        "rule_id",
        "severity",
        "message",
        "resource",
        "file",
        "line",
        "remediation",
        "vuln_ids",
        "exploit_probability",
        "osv_exploit_status",
        "composite_risk_score",
        "risk_band",
        "enrichment_source",
    }