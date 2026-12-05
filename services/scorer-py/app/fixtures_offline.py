"""Deterministic OFFLINE fallback table for OSV.dev / FIRST EPSS enrichment.

When the live APIs are unreachable, rate-limited, or the caller explicitly asks
for offline mode, :mod:`app.enrichment` substitutes an entry from this table so
scores stay byte-for-byte reproducible in CI and on the free tier.

**These values are NOT live API readings.** They are an illustrative snapshot
used only as a fallback, and every entry carries :data:`OFFLINE_SNAPSHOT_NOTE`
so the marker travels with the data all the way to the API response. Probabilities
are deliberately rounded to two decimals (live FIRST EPSS returns five) to make
it obvious that these are not claimed to be current values. The identifier to
signal pairings below are illustrative as well: a live lookup is always the
source of truth. Callers that need current figures should run the scorer in
``mode="auto"`` / ``"online"`` while online.

In particular, the ``known_exploited`` labels here will not necessarily be
reproduced by a live lookup: OSV.dev publishes no canonical exploitation field,
so a live record without an explicit exploitation marker resolves to
``"no_known_exploit"`` (see ``app/enrichment.py``). The fixture table is a
scoring fallback, not an exploitation database.
"""

from __future__ import annotations

from dataclasses import dataclass

# Lifecycle statuses used by the fallback table and by the live OSV parser.
STATUS_KNOWN_EXPLOITED = "known_exploited"
STATUS_NO_KNOWN_EXPLOIT = "no_known_exploit"
STATUS_UNKNOWN = "unknown"

#: Marker attached to every fixture entry (and echoed in the API response
#: whenever offline fixtures were used) so fixture data is never mistaken for
#: a live reading.
OFFLINE_SNAPSHOT_NOTE = (
    "offline fixture snapshot; values illustrative, not a live API reading - "
    "refresh with the live OSV.dev / FIRST EPSS APIs when online"
)


@dataclass(frozen=True)
class OfflineFixture:
    """One offline fallback row for a well-known vulnerability id."""

    vuln_id: str
    epss: float
    osv_exploit_status: str
    label: str
    snapshot_note: str = OFFLINE_SNAPSHOT_NOTE


#: A small table of well-known, widely-referenced vulnerability ids.
#: ~6 rows by design: enough to exercise the scoring paths, small enough to
#: review by hand. All values are illustrative (see module docstring).
OFFLINE_FIXTURES: tuple[OfflineFixture, ...] = (
    OfflineFixture(
        vuln_id="CVE-2021-44228",
        epss=0.94,
        osv_exploit_status=STATUS_KNOWN_EXPLOITED,
        label="Log4Shell (log4j-core remote code execution)",
    ),
    OfflineFixture(
        vuln_id="CVE-2021-45046",
        epss=0.45,
        osv_exploit_status=STATUS_KNOWN_EXPLOITED,
        label="Log4Shell follow-up (denial of service)",
    ),
    OfflineFixture(
        vuln_id="CVE-2022-22965",
        epss=0.39,
        osv_exploit_status=STATUS_KNOWN_EXPLOITED,
        label="Spring4Shell (Spring Framework remote code execution)",
    ),
    OfflineFixture(
        vuln_id="CVE-2023-46604",
        epss=0.78,
        osv_exploit_status=STATUS_KNOWN_EXPLOITED,
        label="Apache ActiveMQ remote code execution",
    ),
    OfflineFixture(
        vuln_id="CVE-2024-3094",
        epss=0.40,
        osv_exploit_status=STATUS_KNOWN_EXPLOITED,
        label="xz-utils supply-chain backdoor",
    ),
    OfflineFixture(
        vuln_id="CVE-2023-44487",
        epss=0.22,
        osv_exploit_status=STATUS_NO_KNOWN_EXPLOIT,
        label="HTTP/2 Rapid Reset (volumetric denial of service)",
    ),
    OfflineFixture(
        vuln_id="GHSA-JFH8-C2JP-5V3Q",
        epss=0.94,
        osv_exploit_status=STATUS_KNOWN_EXPLOITED,
        label=(
            "Log4Shell advisory id in GitHub advisory form (id confirmed against "
            "the live OSV.dev alias list for CVE-2021-44228; values illustrative)"
        ),
    ),
)

# Case-insensitive lookup index; ids are normalized to upper case by
# :func:`fixture_lookup` and by the live client, so "cve-2021-44228" resolves.
_FIXTURES_BY_ID: dict[str, OfflineFixture] = {
    fixture.vuln_id.upper(): fixture for fixture in OFFLINE_FIXTURES
}


def fixture_lookup(vuln_id: str) -> OfflineFixture | None:
    """Return the fixture for ``vuln_id`` (case-insensitive) or ``None``."""
    if not isinstance(vuln_id, str):
        return None
    return _FIXTURES_BY_ID.get(vuln_id.strip().upper())


def is_fixture_id(vuln_id: str) -> bool:
    """True when ``vuln_id`` has an offline fixture row."""
    return fixture_lookup(vuln_id) is not None