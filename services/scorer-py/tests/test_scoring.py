"""Deterministic scoring rules: severity base ordering, clamps, risk bands.

Every test here is a pure function call — no network, no I/O, no clock.
"""

from __future__ import annotations

import json

import httpx
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.scoring import (
    EPSS_BONUS_SCALE,
    KNOWN_EXPLOITED_BONUS,
    MAX_SCORE,
    MIN_SCORE,
    RISK_BAND_ORDER,
    SEVERITY_BASE,
    composite_score,
    risk_band,
    severity_base,
)

# The severity ladder the Rust scanner emits, most severe first.
SEVERITIES_MOST_SEVERE_FIRST = ["Critical", "High", "Medium", "Low"]


def test_severity_base_ordering_is_strictly_descending() -> None:
    bases = [SEVERITY_BASE[severity] for severity in SEVERITIES_MOST_SEVERE_FIRST]
    assert bases == sorted(bases, reverse=True)
    assert len(set(bases)) == len(bases)


def test_severity_base_values_are_the_documented_ones() -> None:
    assert SEVERITY_BASE == {"Critical": 90, "High": 75, "Medium": 50, "Low": 25}


def test_composite_ordering_matches_severity_ordering_for_equal_signals() -> None:
    """Same EPSS + same status: severity alone decides the order."""
    scores = [
        composite_score(severity, epss=0.0, osv_status=None)
        for severity in SEVERITIES_MOST_SEVERE_FIRST
    ]
    assert scores == sorted(scores, reverse=True)
    assert len(set(scores)) == len(scores)


def test_high_severity_plus_epss_outranks_critical_alone() -> None:
    """A strong EPSS signal can lift a lower severity above a bare higher one."""
    bare_critical = composite_score("Critical", epss=None, osv_status=None)
    high_with_exploit = composite_score(
        "High", epss=0.9, osv_status="known_exploited"
    )
    assert high_with_exploit > bare_critical


@pytest.mark.parametrize(
    ("severity", "epss", "osv_status", "expected"),
    [
        # Severity base alone.
        ("Critical", None, None, 90),
        ("High", None, None, 75),
        ("Medium", None, None, 50),
        ("Low", None, None, 25),
        # EPSS bonus is round(epss * 20), added to the base.
        ("High", 0.0, None, 75),
        ("High", 0.4, None, 75 + 8),
        ("Medium", 1.0, None, 50 + EPSS_BONUS_SCALE),
        # Exploit bonus only applies to exactly "known_exploited".
        ("Medium", None, "known_exploited", 50 + KNOWN_EXPLOITED_BONUS),
        ("Medium", None, "no_known_exploit", 50),
        ("Medium", None, "unknown", 50),
        # Both signals.
        ("High", 0.4, "known_exploited", 75 + 8 + KNOWN_EXPLOITED_BONUS),
    ],
)
def test_composite_score_math(
    severity: str, epss: float | None, osv_status: str | None, expected: int
) -> None:
    assert composite_score(severity, epss, osv_status) == expected


def test_clamped_high_end_critical_epss_one_known_exploited_hits_max() -> None:
    score = composite_score("Critical", epss=1.0, osv_status="known_exploited")
    assert score == MAX_SCORE == 100


def test_clamped_low_end_low_severity_no_signals_is_bare_base() -> None:
    score = composite_score("Low", epss=None, osv_status=None)
    assert score == MIN_SCORE + 25 == 25


def test_out_of_range_epss_is_clamped_not_allowed_to_run_away() -> None:
    """Upstream data outside 0..1 cannot push a score past the 0-100 contract."""
    # 5.0 is clamped to the 1.0 ceiling, so the bonus stops at EPSS_BONUS_SCALE.
    assert composite_score("Low", epss=5.0, osv_status="known_exploited") == (
        25 + EPSS_BONUS_SCALE + KNOWN_EXPLOITED_BONUS
    )
    assert composite_score("Low", epss=5.0, osv_status="known_exploited") == (
        composite_score("Low", epss=1.0, osv_status="known_exploited")
    )
    assert composite_score("Low", epss=1.0, osv_status="known_exploited") <= MAX_SCORE
    # A negative probability adds nothing rather than subtracting.
    assert composite_score("Low", epss=-3.0, osv_status=None) == 25


@pytest.mark.parametrize(
    ("score", "expected"),
    [
        (0, "low"),
        (34, "low"),
        (35, "medium"),
        (59, "medium"),
        (60, "high"),
        (79, "high"),
        (80, "critical"),
        (100, "critical"),
    ],
)
def test_risk_band_boundaries(score: int, expected: str) -> None:
    assert risk_band(score) == expected


def test_risk_bands_are_ordered_low_to_critical() -> None:
    assert RISK_BAND_ORDER == ("low", "medium", "high", "critical")
    # Bands must never move backwards as the score climbs.
    bands = [risk_band(score) for score in range(0, 101)]
    band_indices = [RISK_BAND_ORDER.index(band) for band in bands]
    assert band_indices == sorted(band_indices)


def test_severity_base_rejects_unknown_severity() -> None:
    with pytest.raises(ValueError):
        severity_base("Sev-1")


def test_composite_score_rejects_unknown_severity() -> None:
    with pytest.raises(ValueError):
        composite_score("Extreme", epss=0.5, osv_status="known_exploited")


def test_unknown_status_never_earns_the_exploit_bonus() -> None:
    """Only the exact known-exploited status adds bonus points."""
    for status in ("known exploited", "KNOWN_EXPLOITED", "exploited", "unknown"):
        assert composite_score("Medium", None, status) == 50


# ---------------------------------------------------------------------------
# End-to-end scoring through the API, forced offline so every assertion is
# deterministic with NO network access.
# ---------------------------------------------------------------------------


def _api_client() -> TestClient:
    return TestClient(app)


FINDING_LOG4SHELL = {
    "rule_id": "DG0100",
    "severity": "Critical",
    "message": "log4j-core pulled in at a version affected by CVE-2021-44228",
    "resource": "aws_batch_job_definition.job",
    "file": "main.tf",
    "line": 42,
    "vuln_ids": ["CVE-2021-44228"],
}

FINDING_PUBLIC_BUCKET = {
    "rule_id": "DG0002",
    "severity": "High",
    "message": "S3 bucket is publicly readable",
    "resource": "aws_s3_bucket.data",
    "file": "main.tf",
    "line": 8,
}

FINDING_UNKNOWN_VULN = {
    "rule_id": "DG0101",
    "severity": "Medium",
    "message": "dependency flagged by the scanner",
    "resource": "aws_lambda_function.fn",
    "vuln_ids": ["CVE-9999-0001"],
}


def _score(*findings: dict, mode: str = "offline") -> httpx.Response:
    return _api_client().post(
        "/score/findings", json={"findings": list(findings), "mode": mode}
    )


def test_fixture_ids_resolve_through_offline_fixtures() -> None:
    """Well-known ids resolve to their fixture row, never presented as live."""
    response = _score(FINDING_LOG4SHELL)
    assert response.status_code == 200
    finding = response.json()["findings"][0]
    assert finding["enrichment_source"] == "offline_fixture"
    assert finding["exploit_probability"] == pytest.approx(0.94)
    assert finding["osv_exploit_status"] == "known_exploited"
    # 90 base + round(0.94*20) + 10 exploit bonus, clamped at 100.
    assert finding["composite_risk_score"] == 100
    assert finding["risk_band"] == "critical"
    # The fixture marker travels all the way to the API response.
    assert "offline fixture snapshot" in response.json()["snapshot_note"]


def test_offline_mode_is_deterministic_byte_for_byte() -> None:
    first = _score(FINDING_LOG4SHELL, FINDING_PUBLIC_BUCKET, FINDING_UNKNOWN_VULN)
    second = _score(FINDING_LOG4SHELL, FINDING_PUBLIC_BUCKET, FINDING_UNKNOWN_VULN)
    assert first.status_code == second.status_code == 200
    assert first.content == second.content
    assert first.json()["mode_used"] == "offline"


def test_unknown_vuln_id_offline_has_no_invented_signals() -> None:
    response = _score(FINDING_UNKNOWN_VULN)
    assert response.status_code == 200
    finding = response.json()["findings"][0]
    assert finding["exploit_probability"] is None
    assert finding["osv_exploit_status"] == "unknown"
    assert finding["composite_risk_score"] == 50           # severity base only


def test_unknown_severity_is_a_422_through_the_api() -> None:
    payload = dict(FINDING_PUBLIC_BUCKET, severity="Sev-1")
    response = _score(payload)
    assert response.status_code == 422
    assert "unknown severity" in json.dumps(response.json())