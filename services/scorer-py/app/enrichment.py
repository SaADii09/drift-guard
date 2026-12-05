"""OSV.dev + FIRST EPSS enrichment client with a deterministic offline fallback.

Two upstreams are consulted per vulnerability id:

* **OSV.dev** — ``GET https://api.osv.dev/v1/vulns/{id}`` for ids such as
  ``CVE-2021-44228`` / ``GHSA-jfh8-c2jp-5v3q`` (and, for package lookups,
  ``POST https://api.osv.dev/v1/query`` with a ``{package, version}`` body).
* **FIRST EPSS** — ``GET https://api.first.org/data/v1/epss?cve=<id>`` for the
  exploit probability of CVE ids.

Modes:

* ``"offline"`` — never touches the network; every id resolves against
  :mod:`app.fixtures_offline` (ids without a fixture row resolve to
  ``None`` / ``"unknown"``). This is what CI uses, so responses are byte-equal.
* ``"online"`` — live only; any failure raises :class:`EnrichmentError` so the
  API layer can answer 503 instead of silently substituting fixtures.
* ``"auto"`` (default) — live, but **all-or-nothing per id**: any transport
  error, timeout, or non-200 response for an id substitutes that id's offline
  fixture row and marks the entry ``source="offline_fixture"``.

Honesty notes:

* OSV.dev does not publish a canonical exploitation field. A live record only
  upgrades to ``"known_exploited"`` when the record (top level, its
  ``database_specific`` block, or an ``affected[]`` entry) carries an explicit
  exploitation marker — see :func:`osv_exploit_status_from_record`. Otherwise a
  record that exists reports ``"no_known_exploit"`` (absence of a marker is not
  evidence of exploitation) and a missing record reports ``"unknown"``.
* EPSS is only queried for CVE-shaped ids (GHSA and other id forms get a
  ``None`` probability); a 200 response with no matching row is a clean miss,
  not an error.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

import httpx

from app.fixtures_offline import (
    STATUS_NO_KNOWN_EXPLOIT,
    STATUS_UNKNOWN,
    OfflineFixture,
    fixture_lookup,
)

# Endpoints (documented so the fallback story stays reviewable).
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{vuln_id}"
EPSS_URL = "https://api.first.org/data/v1/epss"

#: Per-request timeout for each upstream call. Short on purpose: the scorer
#: must fail fast into its offline fixture rather than hold a request open.
HTTP_TIMEOUT_SECONDS = 5.0
USER_AGENT = "driftguard-scorer/0.1.0 (EPSS/OSV risk scorer)"

# Enrichment modes.
MODE_AUTO = "auto"
MODE_ONLINE = "online"
MODE_OFFLINE = "offline"
SCORING_MODES: tuple[str, ...] = (MODE_AUTO, MODE_ONLINE, MODE_OFFLINE)

# Effective (post-fallback) enrichment modes.
MODE_USED_ONLINE = "online"
MODE_USED_OFFLINE = "offline"

# Per-id source markers.
SOURCE_LIVE = "live"
SOURCE_OFFLINE_FIXTURE = "offline_fixture"

# Statuses carried by live OSV records.
STATUS_KNOWN_EXPLOITED = "known_exploited"

#: Ranking used to collapse several ids on one finding into a single signal.
STATUS_RANK: dict[str, int] = {
    STATUS_KNOWN_EXPLOITED: 3,
    STATUS_NO_KNOWN_EXPLOIT: 2,
    STATUS_UNKNOWN: 1,
}

_CVE_ID_RE = re.compile(r"CVE-\d{4}-\d{4,}")

#: Substrings identifying an OSV reference URL as explicit evidence that the
#: vulnerability is being exploited in the wild — a link into CISA's Known
#: Exploited Vulnerabilities catalog. OSV.dev records carry no canonical
#: exploitation field, so this reference is the strongest public signal the
#: victim-facing record offers (verified live on CVE-2021-44228).
_KEV_REFERENCE_MARKERS: tuple[str, ...] = (
    "known-exploited-vulnerabilities-catalog",
    "known_exploited_vulnerabilities_catalog",
    "cisa.gov/known-exploited",
    "cisa.gov/kev",
)

_EXPLOITATION_MARKERS = frozenset(
    {
        "known_exploited",
        "exploited",
        "exploitation_observed",
        "in_the_wild",
        "kev",
        "cisa_kev",
        "weaponized",
    }
)


class EnrichmentError(RuntimeError):
    """Base class for live-enrichment failures."""


class UpstreamUnavailableError(EnrichmentError):
    """Transport failure / timeout talking to an upstream API."""

    def __init__(self, url: str, reason: str) -> None:
        super().__init__(f"upstream {url} unavailable: {reason}")
        self.url = url
        self.reason = reason


class UpstreamStatusError(EnrichmentError):
    """An upstream answered with a non-200 status (429, 5xx, ...)."""

    def __init__(self, url: str, status_code: int) -> None:
        super().__init__(f"upstream {url} returned HTTP {status_code}")
        self.url = url
        self.status_code = status_code


class UpstreamPayloadError(EnrichmentError):
    """An upstream answered 200 with a body that is not a JSON object."""

    def __init__(self, url: str, reason: str) -> None:
        super().__init__(f"upstream {url} returned an unusable payload: {reason}")
        self.url = url
        self.reason = reason


@dataclass(frozen=True)
class EpssSignal:
    """Parsed FIRST EPSS row for one vulnerability id."""

    cve: str
    epss: float | None
    percentile: float | None
    date: str | None


@dataclass(frozen=True)
class OsvSignal:
    """The bits of an OSV.dev record the scorer actually uses."""

    vuln_id: str
    aliases: tuple[str, ...] = ()
    withdrawn: bool = False
    exploit_status: str = STATUS_UNKNOWN


@dataclass(frozen=True)
class VulnEnrichment:
    """Enrichment signals for one vulnerability id."""

    vuln_id: str
    exploit_probability: float | None
    osv_exploit_status: str
    source: str
    snapshot_note: str | None = None


@dataclass(frozen=True)
class EnrichmentResult:
    """The enrichment signals for a whole request."""

    mode: str
    mode_used: str
    entries: dict[str, VulnEnrichment]

    def get(self, vuln_id: str) -> VulnEnrichment | None:
        """Return the entry for ``vuln_id`` (already normalized), else ``None``."""
        return self.entries.get(normalize_vuln_id(vuln_id))

    @property
    def used_offline_fixture(self) -> bool:
        """True when any entry resolved through the offline fixture path."""
        return any(
            entry.source == SOURCE_OFFLINE_FIXTURE for entry in self.entries.values()
        )

    @property
    def snapshot_note(self) -> str | None:
        """The offline fixture marker, or ``None`` when no fixture values were used."""
        for entry in self.entries.values():
            if entry.source == SOURCE_OFFLINE_FIXTURE and entry.snapshot_note:
                return entry.snapshot_note
        return None


def normalize_vuln_id(vuln_id: str) -> str:
    """Canonical form used for lookups: trimmed and upper-cased."""
    return vuln_id.strip().upper()


def dedupe_vuln_ids(vuln_ids: Iterable[str]) -> list[str]:
    """Normalize ids, drop blanks and duplicates, preserve request order."""
    normalized: list[str] = []
    for vuln_id in vuln_ids:
        if not isinstance(vuln_id, str):
            continue
        clean = normalize_vuln_id(vuln_id)
        if clean and clean not in normalized:
            normalized.append(clean)
    return normalized


def looks_like_cve(vuln_id: str) -> bool:
    """True for CVE-shaped ids (the only form FIRST EPSS accepts)."""
    return bool(_CVE_ID_RE.fullmatch(normalize_vuln_id(vuln_id)))


# ---------------------------------------------------------------------------
# Pure parsing helpers (unit-tested against canned payloads, no network).
# ---------------------------------------------------------------------------


def _to_float(value: object) -> float | None:
    """Best-effort float conversion; ``None``/non-numeric becomes ``None``."""
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    try:
        return float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None


def _to_optional_str(value: object) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def parse_epss_entry(payload: dict, vuln_id: str) -> EpssSignal | None:
    """Parse a FIRST EPSS ``/v1/epss`` payload for a single CVE id.

    Expected shape::

        {"status": "OK", "data": [{"cve": "CVE-2021-44228", "epss": "0.94105",
                                   "percentile": "0.99921", "date": "2026-12-05"}]}

    Returns ``None`` for a non-dict payload, a missing/empty ``data`` list, a
    non-numeric ``epss``, or when no row matches ``vuln_id`` (a 200 with no
    row is a clean miss, not an error).
    """
    if not isinstance(payload, dict):
        return None
    data = payload.get("data")
    if not isinstance(data, list):
        return None
    wanted = normalize_vuln_id(vuln_id)
    for item in data:
        if not isinstance(item, dict):
            continue
        if normalize_vuln_id(str(item.get("cve", ""))) != wanted:
            continue
        return EpssSignal(
            cve=wanted,
            epss=_to_float(item.get("epss")),
            percentile=_to_float(item.get("percentile")),
            date=_to_optional_str(item.get("date")),
        )
    return None


def parse_epss(payload: dict, vuln_id: str | None = None) -> float | None:
    """Parse a FIRST EPSS payload down to the exploit probability only.

    The spec-facing convenience wrapper around :func:`parse_epss_entry`:
    ``vuln_id`` selects the row to read, and when it is omitted the first row
    carrying a numeric probability is used. Returns ``None`` for a non-dict
    payload, a missing/empty ``data`` list, a row with a non-numeric ``epss``,
    or a clean miss (200 with no matching row) — never a fabricated ``0``.
    """
    if not isinstance(payload, dict):
        return None
    if vuln_id is not None:
        signal = parse_epss_entry(payload, vuln_id)
        return signal.epss if signal is not None else None

    rows = payload.get("data")
    if not isinstance(rows, list):
        return None
    for row in rows:
        if not isinstance(row, dict):
            continue
        probability = _to_float(row.get("epss"))
        if probability is not None:
            return probability
    return None


def parse_osv_query_response(payload: dict) -> list[str]:
    """Parse an OSV.dev ``/v1/query`` (POST) response into vuln ids.

    Expected shape: ``{"vulns": [{"id": "GHSA-...", ...}, ...]}``.
    Ids are normalized and de-duplicated, order preserved. A payload without a
    usable ``vulns`` list yields ``[]``.
    """
    if not isinstance(payload, dict):
        return []
    vulns = payload.get("vulns")
    if not isinstance(vulns, list):
        return []
    ids: list[str] = []
    for entry in vulns:
        if not isinstance(entry, dict):
            continue
        vuln_id = _to_optional_str(entry.get("id"))
        if not vuln_id:
            continue
        normalized = normalize_vuln_id(vuln_id)
        if normalized not in ids:
            ids.append(normalized)
    return ids


def parse_osv_vuln_response(payload: dict) -> OsvSignal:
    """Parse an OSV.dev ``/v1/vulns/{id}`` record into an :class:`OsvSignal`.

    A payload that is not a JSON object, has no ``id``, is empty, or is a
    withdrawn advisory carries no usable signal, so its status is
    ``"unknown"``. A real record is passed to
    :func:`osv_exploit_status_from_record`.
    """
    if not isinstance(payload, dict) or not payload:
        return OsvSignal(vuln_id="", exploit_status=STATUS_UNKNOWN)
    vuln_id = _to_optional_str(payload.get("id")) or ""
    raw_aliases = payload.get("aliases")
    aliases: list[str] = []
    if isinstance(raw_aliases, list):
        for alias in raw_aliases:
            text = _to_optional_str(alias)
            if text:
                aliases.append(normalize_vuln_id(text))
    withdrawn = bool(payload.get("withdrawn"))
    has_record = bool(vuln_id) and not withdrawn
    return OsvSignal(
        vuln_id=normalize_vuln_id(vuln_id) if vuln_id else "",
        aliases=tuple(aliases),
        withdrawn=withdrawn,
        exploit_status=(
            osv_exploit_status_from_record(payload)
            if has_record
            else STATUS_UNKNOWN
        ),
    )


def parse_osv_vuln(payload: dict) -> OsvSignal:
    """Spec-facing alias of :func:`parse_osv_vuln_response`.

    Parses a canned / live ``GET https://api.osv.dev/v1/vulns/{id}`` record
    into the fields the scorer uses (``vuln_id``, ``aliases``, ``withdrawn``,
    ``exploit_status``) with no network access.
    """
    return parse_osv_vuln_response(payload)


def _references_signal_exploitation(record: dict) -> bool:
    """True when a reference URL is explicit evidence of in-the-wild exploitation.

    Only a link into CISA's Known Exploited Vulnerabilities catalog counts
    (:data:`_KEV_REFERENCE_MARKERS`): an advisory, fix commit or blog URL is not
    evidence that anyone is exploiting the vulnerability.
    """
    references = record.get("references")
    if not isinstance(references, list):
        return False
    for reference in references:
        if not isinstance(reference, dict):
            continue
        url = _to_optional_str(reference.get("url"))
        if not url:
            continue
        lowered = url.lower()
        if any(marker in lowered for marker in _KEV_REFERENCE_MARKERS):
            return True
    return False


def osv_exploit_status_from_record(record: dict) -> str:
    """Derive DriftGuard's exploit-status signal from an OSV.dev record.

    OSV.dev has no canonical exploitation field, so this upgrades to
    ``"known_exploited"`` **only** on an explicit marker — either
    ``exploitation`` / ``exploitation_state`` / ``exploitation_status`` at the
    top level or inside ``database_specific`` (checked for the record itself
    and for every ``affected[]`` entry), or a reference URL pointing at CISA's
    Known Exploited Vulnerabilities catalog (see :func:`_references_signal_exploitation`).
    A withdrawn advisory carries no usable signal and is reported as
    ``"unknown"``. A record with no marker is
    reported as ``"no_known_exploit"``: absence of a marker is not evidence that
    nobody is exploiting it.
    """
    if not isinstance(record, dict):
        return STATUS_UNKNOWN
    if record.get("withdrawn"):
        return STATUS_UNKNOWN

    candidates: list[object] = [
        record.get("exploitation"),
        record.get("exploitation_state"),
        record.get("exploitation_status"),
    ]
    database_specific = record.get("database_specific")
    if isinstance(database_specific, dict):
        candidates.extend(
            [
                database_specific.get("exploitation"),
                database_specific.get("exploitation_state"),
                database_specific.get("exploitation_status"),
            ]
        )
    affected = record.get("affected")
    if isinstance(affected, list):
        for entry in affected:
            if not isinstance(entry, dict):
                continue
            entry_db = entry.get("database_specific")
            if isinstance(entry_db, dict):
                candidates.extend(
                    [
                        entry_db.get("exploitation"),
                        entry_db.get("exploitation_state"),
                        entry_db.get("exploitation_status"),
                    ]
                )

    for candidate in candidates:
        if not isinstance(candidate, str):
            continue
        marker = candidate.strip().lower().replace(" ", "_").replace("-", "_")
        if marker in _EXPLOITATION_MARKERS:
            return STATUS_KNOWN_EXPLOITED
    if _references_signal_exploitation(record):
        return STATUS_KNOWN_EXPLOITED
    return STATUS_NO_KNOWN_EXPLOIT


# ---------------------------------------------------------------------------
# HTTP plumbing.
# ---------------------------------------------------------------------------


def osv_vuln_url(vuln_id: str) -> str:
    """URL for the OSV.dev vulns-by-id endpoint."""
    return OSV_VULN_URL.format(vuln_id=normalize_vuln_id(vuln_id))


def decode_response(response: object, url: str) -> dict:
    """Decode an upstream response into a JSON object.

    Non-200 statuses (HTTP 429 rate limits included) raise
    :class:`UpstreamStatusError`; a body that is not a JSON object raises
    :class:`UpstreamPayloadError`. Transport-level failures are translated by
    the callers so the rest of the module only ever deals with
    ``EnrichmentError``.
    """
    status_code = getattr(response, "status_code", None)
    if status_code != 200:
        raise UpstreamStatusError(url, status_code)
    try:
        payload = response.json()  # type: ignore[attr-defined]
    except ValueError as exc:
        raise UpstreamPayloadError(url, "body is not valid JSON") from exc
    if not isinstance(payload, dict):
        raise UpstreamPayloadError(url, "body is not a JSON object")
    return payload


async def _get(
    client: httpx.AsyncClient, url: str, params: dict[str, str] | None = None
) -> dict:
    """GET one JSON object, translating every failure into an ``EnrichmentError``.

    Transport errors and timeouts raise :class:`UpstreamUnavailableError`.
    """
    try:
        response = await client.get(url, params=params)
    except httpx.HTTPError as exc:  # timeouts, connection errors, ...
        raise UpstreamUnavailableError(
            url, str(exc) or exc.__class__.__name__
        ) from exc
    return decode_response(response, url)


async def _enrich_one_live(client: httpx.AsyncClient, vuln_id: str) -> VulnEnrichment:
    """Resolve one id from the live APIs (any failure raises)."""
    osv_signal = parse_osv_vuln_response(await _get(client, osv_vuln_url(vuln_id)))

    epss: float | None = None
    if looks_like_cve(vuln_id):
        epss_payload = await _get(client, EPSS_URL, params={"cve": vuln_id})
        epss_signal = parse_epss_entry(epss_payload, vuln_id)
        if epss_signal is not None:
            epss = epss_signal.epss

    return VulnEnrichment(
        vuln_id=vuln_id,
        exploit_probability=epss,
        osv_exploit_status=osv_signal.exploit_status,
        source=SOURCE_LIVE,
    )


def _fixture_entry(vuln_id: str) -> VulnEnrichment:
    """Resolve one id from the offline fixture table.

    A known id carries its illustrative fixture values plus
    ``snapshot_note``. An unknown id still resolves through the offline path, to
    ``None`` / ``"unknown"`` and no snapshot note (nothing was invented).
    """
    fixture: OfflineFixture | None = fixture_lookup(vuln_id)
    if fixture is None:
        return VulnEnrichment(
            vuln_id=vuln_id,
            exploit_probability=None,
            osv_exploit_status=STATUS_UNKNOWN,
            source=SOURCE_OFFLINE_FIXTURE,
        )
    return VulnEnrichment(
        vuln_id=vuln_id,
        exploit_probability=fixture.epss,
        osv_exploit_status=fixture.osv_exploit_status,
        source=SOURCE_OFFLINE_FIXTURE,
        snapshot_note=fixture.snapshot_note,
    )


async def _enrich_offline(vuln_ids: Sequence[str]) -> dict[str, VulnEnrichment]:
    """Resolve every id from the fixture table. No client is ever constructed."""
    return {vuln_id: _fixture_entry(vuln_id) for vuln_id in vuln_ids}


async def _enrich_auto(vuln_ids: Sequence[str]) -> dict[str, VulnEnrichment]:
    """Live lookups with a per-id offline fixture fallback."""
    async with httpx.AsyncClient(
        timeout=HTTP_TIMEOUT_SECONDS, headers={"User-Agent": USER_AGENT}
    ) as client:
        results = await asyncio.gather(
            *(_enrich_one_live(client, vuln_id) for vuln_id in vuln_ids),
            return_exceptions=True,
        )
    entries: dict[str, VulnEnrichment] = {}
    for vuln_id, result in zip(vuln_ids, results, strict=True):
        entries[vuln_id] = (
            _fixture_entry(vuln_id)
            if isinstance(result, BaseException)
            else result
        )
    return entries


async def _enrich_online(vuln_ids: Sequence[str]) -> dict[str, VulnEnrichment]:
    """Strict live lookups: any failure propagates as an ``EnrichmentError``."""
    async with httpx.AsyncClient(
        timeout=HTTP_TIMEOUT_SECONDS, headers={"User-Agent": USER_AGENT}
    ) as client:
        results = await asyncio.gather(
            *(_enrich_one_live(client, vuln_id) for vuln_id in vuln_ids)
        )
    return {vuln_id: result for vuln_id, result in zip(vuln_ids, results, strict=True)}


def resolve_signals(
    vuln_ids: Sequence[str], enrichment: EnrichmentResult
) -> tuple[float | None, str | None, str]:
    """Collapse the ids on one finding into a single signal triple.

    Deterministic rules (documented so the output is explainable):

    * ``exploit_probability`` — the **maximum** non-``None`` EPSS probability
      across the finding's ids (the worst signal wins); ``None`` when none of
      the ids carries a probability.
    * ``osv_exploit_status`` — the **strongest** status by
      :data:`STATUS_RANK` (``known_exploited`` > ``no_known_exploit`` >
      ``unknown``); ``None`` only when the finding carried no ids at all.
    * ``enrichment_source`` — ``"live"`` when *every* id resolved live,
      ``"offline_fixture"`` when at least one id went through the fixture path,
      and ``"none"`` when the finding carried no ids.
    """
    entries: list[VulnEnrichment] = []
    for vuln_id in vuln_ids:
        entry = enrichment.get(vuln_id)
        if entry is not None:
            entries.append(entry)

    if not entries:
        return None, None, "none"

    probabilities = [
        entry.exploit_probability
        for entry in entries
        if entry.exploit_probability is not None
    ]
    statuses = [entry.osv_exploit_status for entry in entries]
    status = max(statuses, key=lambda value: STATUS_RANK.get(value, 0))
    if all(entry.source == SOURCE_LIVE for entry in entries):
        source = SOURCE_LIVE
    else:
        source = SOURCE_OFFLINE_FIXTURE
    return (max(probabilities) if probabilities else None), status, source


async def enrich(
    vuln_ids: Sequence[str], mode: str = MODE_AUTO
) -> EnrichmentResult:
    """Enrich vulnerability ids with EPSS probability + OSV exploit status.

    Args:
        vuln_ids: vulnerability ids (CVE-... / GHSA-... forms). Blank ids and
            duplicates are dropped; order is preserved in the result.
        mode: ``"auto"``, ``"online"`` or ``"offline"``.

    Returns:
        An :class:`EnrichmentResult` carrying one :class:`VulnEnrichment` per
        normalized id.

    Raises:
        EnrichmentError: only in ``"online"`` mode, when a live lookup fails.
        ValueError: for an unknown ``mode``.
    """
    requested = mode.strip().lower()
    if requested not in SCORING_MODES:
        allowed = ", ".join(SCORING_MODES)
        raise ValueError(f"unknown mode {mode!r}; expected one of: {allowed}")

    ids = dedupe_vuln_ids(vuln_ids)

    if requested == MODE_OFFLINE:
        entries = await _enrich_offline(ids)
        return EnrichmentResult(
            mode=requested, mode_used=MODE_USED_OFFLINE, entries=entries
        )

    if not ids:
        # Nothing to enrich, so nothing was attempted and nothing fell back.
        return EnrichmentResult(
            mode=requested, mode_used=MODE_USED_ONLINE, entries={}
        )

    if requested == MODE_ONLINE:
        entries = await _enrich_online(ids)
        return EnrichmentResult(
            mode=requested, mode_used=MODE_USED_ONLINE, entries=entries
        )

    entries = await _enrich_auto(ids)
    mode_used = (
        MODE_USED_ONLINE
        if all(entry.source == SOURCE_LIVE for entry in entries.values())
        else MODE_USED_OFFLINE
    )
    return EnrichmentResult(mode=requested, mode_used=mode_used, entries=entries)