"""Enrichment tests: offline determinism, API payload parsing, live fallbacks.

Every test is deterministic with NO real network access — either the offline
path is exercised, or ``httpx.AsyncClient.get``/``post`` are monkeypatched with
canned responses / hard failures.
"""

from __future__ import annotations

import asyncio

import httpx
import pytest

from app import enrichment
from app.enrichment import (
    MODE_AUTO,
    MODE_OFFLINE,
    MODE_ONLINE,
    SOURCE_LIVE,
    SOURCE_OFFLINE_FIXTURE,
    UpstreamStatusError,
    EnrichmentError,
    enrich,
    looks_like_cve,
    osv_exploit_status_from_record,
    parse_epss,
    parse_epss_entry,
    parse_osv_query_response,
    parse_osv_vuln,
    parse_osv_vuln_response,
    resolve_signals,
)
from app.fixtures_offline import (
    OFFLINE_SNAPSHOT_NOTE,
    fixture_lookup,
)

FIXTURE_ID = "CVE-2021-44228"          # Log4Shell, exploited in the fixture table
UNKNOWN_ID = "CVE-9999-0001"           # deliberately absent from the fixture table
GHSA_ID = "GHSA-JFH8-C2JP-5V3Q"

# A realistic FIRST EPSS payload (one row, string-typed numbers).
EPSS_PAYLOAD = {
    "status": "OK",
    "status-code": 200,
    "total": 1,
    "data": [
        {
            "cve": "CVE-2021-44228",
            "epss": "0.94105",
            "percentile": "0.99921",
            "date": "2026-12-05",
        }
    ],
}

# OSV.dev /v1/vulns/{id} record shape (GHSA-style, no exploitation marker).
OSV_VULN_PAYLOAD = {
    "id": "GHSA-JFH8-C2JP-5V3Q",
    "aliases": ["CVE-2021-44228"],
    "modified": "2026-11-20T00:00:00Z",
    "published": "2021-12-10T00:00:00Z",
    "summary": "Remote code injection in Log4j2",
    "affected": [
        {
            "package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.15.0"}]}],
        }
    ],
}

# A live OSV.dev record for CVE-2021-44228 whose only exploitation signal is a
# reference URL into CISA's Known Exploited Vulnerabilities catalog (this is
# what the real api.osv.dev record carries — verified with curl).
OSV_KEV_VULN_PAYLOAD = {
    "id": FIXTURE_ID,
    "aliases": [GHSA_ID],
    "summary": "Remote code injection in Log4j",
    "references": [
        {"type": "ADVISORY", "url": "https://logging.apache.org/security"},
        {
            "type": "WEB",
            "url": (
                "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
                "?field_cve=CVE-2021-44228"
            ),
        },
    ],
}

# OSV.dev /v1/query POST response shape.
OSV_QUERY_PAYLOAD = {
    "vulns": [
        {"id": "GHSA-JFH8-C2JP-5V3Q", "modified": "2026-11-20T00:00:00Z"},
        {"id": "GHSA-JFH8-C2JP-5V3Q"},                      # duplicate id
        {"id": "CVE-2021-45046"},                           # second alias
        {"id": ""},                                          # blank id -> dropped
        {"not": "a record"},                                 # no id -> dropped
    ]
}


def _canned(status_code: int, payload: dict) -> httpx.Response:
    """A hand-built httpx.Response (no request needed to build one)."""
    return httpx.Response(status_code, json=payload)


@pytest.fixture
def no_network(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Hard-fail any httpx call and record the URLs that were attempted."""
    attempted: list[str] = []

    async def fail_get(self, url, **kwargs):  # type: ignore[no-untyped-def]
        attempted.append(str(url))
        raise AssertionError(f"network access attempted: {url}")

    async def fail_post(self, url, **kwargs):  # type: ignore[no-untyped-def]
        attempted.append(str(url))
        raise AssertionError(f"network access attempted: {url}")

    monkeypatch.setattr(httpx.AsyncClient, "get", fail_get)
    monkeypatch.setattr(httpx.AsyncClient, "post", fail_post)
    return attempted


@pytest.fixture
def canned_get(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Serve canned 200/429 responses for the OSV + EPSS endpoints."""
    requested: list[str] = []

    async def fake_get(self, url, **kwargs):  # type: ignore[no-untyped-def]
        requested.append(str(url))
        if "api.osv.dev" in str(url):
            return _canned(200, OSV_VULN_PAYLOAD)
        return _canned(200, EPSS_PAYLOAD)

    monkeypatch.setattr(httpx.AsyncClient, "get", fake_get)
    monkeypatch.setattr(httpx.AsyncClient, "post", fake_get)
    return requested


@pytest.fixture
def rate_limited(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Every upstream answer with HTTP 429 (too many requests)."""
    requested: list[str] = []

    async def fake_get(self, url, **kwargs):  # type: ignore[no-untyped-def]
        requested.append(str(url))
        return _canned(429, {"detail": "rate limited"})

    monkeypatch.setattr(httpx.AsyncClient, "get", fake_get)
    monkeypatch.setattr(httpx.AsyncClient, "post", fake_get)
    return requested


# ---------------------------------------------------------------------------
# Pure parsing helpers.
# ---------------------------------------------------------------------------


def test_parse_epss_entry_matches_cve_row() -> None:
    signal = parse_epss_entry(EPSS_PAYLOAD, FIXTURE_ID)
    assert signal is not None
    assert signal.cve == FIXTURE_ID
    assert signal.epss == pytest.approx(0.94105)
    assert signal.percentile == pytest.approx(0.99921)
    assert signal.date == "2026-12-05"


def test_parse_epss_entry_is_case_insensitive_on_the_cve_id() -> None:
    signal = parse_epss_entry(EPSS_PAYLOAD, "cve-2021-44228")
    assert signal is not None
    assert signal.epss == pytest.approx(0.94105)


def test_parse_epss_entry_missing_row_is_a_clean_miss() -> None:
    assert parse_epss_entry(EPSS_PAYLOAD, "CVE-2024-99999") is None


def test_parse_epss_entry_rejects_unusable_payloads() -> None:
    assert parse_epss_entry({}, FIXTURE_ID) is None
    assert parse_epss_entry({"data": None}, FIXTURE_ID) is None
    assert parse_epss_entry({"data": "notalist"}, FIXTURE_ID) is None
    assert parse_epss_entry({"data": ["notadict"]}, FIXTURE_ID) is None
    assert parse_epss_entry({"status": "ERROR"}, FIXTURE_ID) is None
    # A row exists but carries no usable probability -> signal with epss None.
    row = parse_epss_entry({"data": [{"cve": FIXTURE_ID, "epss": "n/a"}]}, FIXTURE_ID)
    assert row is not None
    assert row.epss is None


def test_parse_osv_query_response_dedupes_and_normalizes_ids() -> None:
    ids = parse_osv_query_response(OSV_QUERY_PAYLOAD)
    assert ids == ["GHSA-JFH8-C2JP-5V3Q", "CVE-2021-45046"]


def test_parse_osv_query_response_rejects_unusable_payloads() -> None:
    assert parse_osv_query_response({}) == []
    assert parse_osv_query_response({"vulns": None}) == []
    assert parse_osv_query_response({"vulns": "nope"}) == []


def test_parse_osv_vuln_response_shapes() -> None:
    signal = parse_osv_vuln_response(OSV_VULN_PAYLOAD)
    assert signal.vuln_id == GHSA_ID
    assert signal.aliases == (FIXTURE_ID,)
    assert signal.withdrawn is False
    # No exploitation marker in this record -> conservative "no_known_exploit".
    assert signal.exploit_status == "no_known_exploit"
    assert parse_osv_vuln_response({}).exploit_status == "unknown"


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        ({}, "no_known_exploit"),
        ({"database_specific": {"exploitation": "known_exploited"}}, "known_exploited"),
        ({"exploitation_state": "exploited"}, "known_exploited"),
        ({"database_specific": {"exploitation_state": "in-the-wild"}}, "known_exploited"),
        (
            {"affected": [{"database_specific": {"exploitation": "known_exploited"}}]},
            "known_exploited",
        ),
        ({"database_specific": {"exploitation": "suspected"}}, "no_known_exploit"),
        ({"withdrawn": "2026-01-01T00:00:00Z"}, "unknown"),
        ({"database_specific": "notadict"}, "no_known_exploit"),
    ],
)
def test_osv_exploit_status_derivation(record: dict, expected: str) -> None:
    assert osv_exploit_status_from_record(record) == expected


def test_parse_osv_vuln_reads_the_spec_named_helper() -> None:
    """``parse_osv_vuln`` is the spec-facing name for the pure OSV record parser."""
    signal = parse_osv_vuln(OSV_VULN_PAYLOAD)
    assert signal.vuln_id == GHSA_ID
    assert signal.aliases == (FIXTURE_ID,)
    assert signal.exploit_status == "no_known_exploit"
    assert parse_osv_vuln({}).exploit_status == "unknown"


def test_parse_epss_returns_only_the_probability() -> None:
    assert parse_epss(EPSS_PAYLOAD, FIXTURE_ID) == pytest.approx(0.94105)
    assert parse_epss(EPSS_PAYLOAD, "cve-2021-44228") == pytest.approx(0.94105)
    # No id supplied: the first usable row wins.
    assert parse_epss(EPSS_PAYLOAD) == pytest.approx(0.94105)
    # Clean misses stay None, never a fabricated 0.
    assert parse_epss(EPSS_PAYLOAD, "CVE-2024-99999") is None
    assert parse_epss({}, FIXTURE_ID) is None


def test_cisa_kev_reference_marks_the_record_as_exploited() -> None:
    """A CISA KEV catalog link is explicit evidence, so the record is exploited."""
    assert osv_exploit_status_from_record(OSV_KEV_VULN_PAYLOAD) == "known_exploited"
    # An advisory-only reference list is not evidence of exploitation.
    assert (
        osv_exploit_status_from_record(
            {"references": [{"url": "https://logging.apache.org/security"}]}
        )
        == "no_known_exploit"
    )


def test_looks_like_cve_only_matches_cve_shape() -> None:
    assert looks_like_cve("CVE-2021-44228")
    assert looks_like_cve("cve-2021-44228")
    assert not looks_like_cve(GHSA_ID)
    assert not looks_like_cve("CVE-21-1")
    assert not looks_like_cve("PYSEC-2021-42")


# ---------------------------------------------------------------------------
# Modes and fallbacks.
# ---------------------------------------------------------------------------


def test_offline_mode_never_touches_the_network(no_network: list[str]) -> None:
    result = asyncio.run(enrich([FIXTURE_ID], mode=MODE_OFFLINE))
    assert no_network == []                      # no httpx call was constructed
    assert result.mode_used == "offline"
    entry = result.get(FIXTURE_ID)
    assert entry is not None
    assert entry.source == SOURCE_OFFLINE_FIXTURE
    assert entry.exploit_probability == fixture_lookup(FIXTURE_ID).epss
    assert entry.osv_exploit_status == "known_exploited"
    assert entry.snapshot_note == OFFLINE_SNAPSHOT_NOTE


def test_offline_mode_is_deterministic_for_unknown_ids(no_network: list[str]) -> None:
    """An id with no fixture row: no probability invented, status "unknown"."""
    result = asyncio.run(enrich([UNKNOWN_ID], mode=MODE_OFFLINE))
    entry = result.get(UNKNOWN_ID)
    assert entry is not None
    assert entry.exploit_probability is None
    assert entry.osv_exploit_status == "unknown"
    assert entry.source == SOURCE_OFFLINE_FIXTURE
    assert entry.snapshot_note is None          # no fixture values were used


def test_auto_mode_falls_back_to_fixture_on_transport_failure(
    no_network: list[str],
) -> None:
    result = asyncio.run(enrich([FIXTURE_ID, GHSA_ID], mode=MODE_AUTO))
    # The ids were attempted live first ...
    assert len(no_network) == 2
    # ... then resolved from the offline fixtures.
    assert result.mode_used == "offline"
    assert [entry.source for entry in result.entries.values()] == [
        SOURCE_OFFLINE_FIXTURE,
        SOURCE_OFFLINE_FIXTURE,
    ]
    assert result.snapshot_note == OFFLINE_SNAPSHOT_NOTE


def test_rate_limited_response_falls_back_to_fixture(rate_limited: list[str]) -> None:
    result = asyncio.run(enrich([FIXTURE_ID], mode=MODE_AUTO))
    assert rate_limited                          # HTTP 429 was really returned
    assert result.mode_used == "offline"
    entry = result.get(FIXTURE_ID)
    assert entry is not None
    assert entry.source == SOURCE_OFFLINE_FIXTURE
    assert entry.snapshot_note == OFFLINE_SNAPSHOT_NOTE


def test_non_200_status_is_a_live_failure_error() -> None:
    response = httpx.Response(429, json={"detail": "rate limited"})
    with pytest.raises(UpstreamStatusError) as excinfo:
        _ = enrichment.decode_response(response, "https://api.first.org/data/v1/epss")
    assert excinfo.value.status_code == 429


def test_online_mode_propagates_the_upstream_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Strict "online" mode raises instead of substituting a fixture."""

    async def fail_get(self, url, **kwargs):  # type: ignore[no-untyped-def]
        raise httpx.ConnectError("offline", request=httpx.Request("GET", str(url)))

    monkeypatch.setattr(httpx.AsyncClient, "get", fail_get)
    monkeypatch.setattr(httpx.AsyncClient, "post", fail_get)

    with pytest.raises(EnrichmentError):
        asyncio.run(enrich([FIXTURE_ID], mode=MODE_ONLINE))


def test_canned_live_responses_resolve_live(canned_get: list[str]) -> None:
    """With canned 200s the auto path stays live and never uses fixtures."""
    result = asyncio.run(enrich([GHSA_ID], mode=MODE_AUTO))
    assert result.mode_used == "online"
    entry = result.get(GHSA_ID)
    assert entry is not None
    assert entry.source == SOURCE_LIVE
    # GHSA ids are not queried against EPSS (CVE ids only).
    assert entry.exploit_probability is None
    assert entry.osv_exploit_status == "no_known_exploit"
    assert "api.osv.dev" in canned_get[0]


def test_lookup_and_dedup_normalize_ids(no_network: list[str]) -> None:
    """Blank ids, dupes and case differences collapse to one entry."""
    result = asyncio.run(
        enrich([" cve-2021-44228 ", "CVE-2021-44228", "", FIXTURE_ID], mode=MODE_OFFLINE)
    )
    assert list(result.entries) == [FIXTURE_ID]


def test_unknown_mode_is_rejected() -> None:
    with pytest.raises(ValueError):
        asyncio.run(enrich([FIXTURE_ID], mode="sattelite"))


def test_resolve_signals_worst_probability_and_strongest_status_win(
    no_network: list[str],
) -> None:
    result = asyncio.run(enrich([FIXTURE_ID, "CVE-2024-3094"], mode=MODE_OFFLINE))
    epss, status, source = resolve_signals([FIXTURE_ID, "CVE-2024-3094"], result)
    assert epss == max(0.94, 0.40)
    assert status == "known_exploited"
    assert source == SOURCE_OFFLINE_FIXTURE


def test_resolve_signals_without_ids(no_network: list[str]) -> None:
    result = asyncio.run(enrich([], mode=MODE_OFFLINE))
    assert resolve_signals([], result) == (None, None, "none")