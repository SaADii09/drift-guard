"""Pydantic v2 request/response models for the DriftGuard scorer API.

The input shape matches the ``Finding`` struct that ``services/scanner-rs``
emits (``rule_id``, ``severity``, ``message``, ``resource``, ``file``,
``line``, ``remediation``) plus the optional ``vuln_ids`` the scorer needs to
enrich with OSV.dev / FIRST EPSS data. Unknown extra fields are ignored, so a
raw scanner finding can be posted unchanged.
"""

from __future__ import annotations

from pydantic import BaseModel, Field, field_validator

from app.fixtures_offline import STATUS_UNKNOWN
from app.scoring import SEVERITY_BASE

# Enrichment modes accepted by ``POST /score/findings``.
MODE_AUTO = "auto"
MODE_ONLINE = "online"
MODE_OFFLINE = "offline"
SCORING_MODES: tuple[str, ...] = (MODE_AUTO, MODE_ONLINE, MODE_OFFLINE)

# ``enrichment_source`` values.
SOURCE_NONE = "none"
SOURCE_LIVE = "live"
SOURCE_OFFLINE_FIXTURE = "offline_fixture"


class ScoreFinding(BaseModel):
    """One scanner finding to enrich and score.

    ``severity`` is normalized case-insensitively (``"critical"`` becomes
    ``"Critical"``); an unknown severity is a 422 validation error so the
    deterministic severity base always exists.

    ``vuln_ids`` is normalized to stripped upper-case ids with blanks and
    duplicates removed (input order preserved).
    """

    rule_id: str
    severity: str
    message: str
    resource: str
    file: str | None = None
    line: int | None = None
    remediation: str = ""
    vuln_ids: list[str] = Field(default_factory=list)

    @field_validator("severity")
    @classmethod
    def _normalize_severity(cls, value: str) -> str:
        """Normalize severity casing and reject unknown severity names."""
        normalized = value.strip().title()
        if normalized not in SEVERITY_BASE:
            known = ", ".join(SEVERITY_BASE)
            raise ValueError(
                f"unknown severity {value!r}; expected one of: {known}"
            )
        return normalized

    @field_validator("vuln_ids", mode="before")
    @classmethod
    def _normalize_vuln_ids(cls, value: object) -> list[str]:
        """Accept a bare string or a list; strip, upper-case, drop blanks/dupes."""
        if value is None:
            return []
        raw: list[object]
        if isinstance(value, str):
            raw = [value]
        elif isinstance(value, (list, tuple)):
            raw = list(value)
        else:
            raise ValueError("vuln_ids must be a list of vulnerability id strings")

        normalized: list[str] = []
        for item in raw:
            if not isinstance(item, str):
                raise ValueError(
                    "vuln_ids entries must be strings, got "
                    f"{type(item).__name__}"
                )
            vuln_id = item.strip().upper()
            if vuln_id and vuln_id not in normalized:
                normalized.append(vuln_id)
        return normalized


class ScoreRequest(BaseModel):
    """Body of ``POST /score/findings``.

    ``findings`` requires at least one entry: an empty batch is a 422 with a
    clear detail (``"List should have at least 1 item after validation, not
    0"``) rather than a silently empty 200 response.

    ``mode`` selects the enrichment source:

    * ``"auto"`` (default) — try the live OSV.dev / FIRST EPSS APIs and fall
      back per-vulnerability-id to the offline fixture on any timeout,
      transport error, or non-200 response.
    * ``"online"`` — live only; a live failure surfaces as HTTP 503 with the
      upstream detail instead of silently substituting fixtures.
    * ``"offline"`` — offline fixtures only; the scorer never touches the
      network, which is what CI uses for byte-equal responses.
    """

    findings: list[ScoreFinding] = Field(min_length=1)
    mode: str = MODE_AUTO

    @field_validator("mode")
    @classmethod
    def _normalize_mode(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in SCORING_MODES:
            allowed = ", ".join(SCORING_MODES)
            raise ValueError(f"unknown mode {value!r}; expected one of: {allowed}")
        return normalized


class ScoredFinding(ScoreFinding):
    """A :class:`ScoreFinding` plus its enrichment signals and scores.

    ``exploit_probability`` / ``osv_exploit_status`` are ``None`` only when a
    finding carried no ``vuln_ids`` (nothing to enrich). When ids were
    supplied but unknown, ``osv_exploit_status`` is ``"unknown"`` and the
    probability stays ``None`` — never a fabricated 0.

    ``enrichment_source`` is ``"none"`` (no ids supplied), ``"live"`` (every id
    resolved from the live APIs), or ``"offline_fixture"`` (at least one id
    resolved through the offline fixture path; ``snapshot_note`` is then set on
    the response whenever real fixture values were used).
    """

    exploit_probability: float | None = None
    osv_exploit_status: str | None = None
    composite_risk_score: int
    risk_band: str
    enrichment_source: str


class ScoreResponse(BaseModel):
    """Body returned by ``POST /score/findings``.

    ``mode_used`` is the enrichment mode that actually ran: ``"online"`` when
    every supplied id came from the live APIs, otherwise ``"offline"``.

    ``snapshot_note`` is populated only when offline fixture values were used,
    so fixture-derived scores are always labeled as such.
    """

    findings: list[ScoredFinding]
    scored_count: int
    mode_used: str
    snapshot_note: str | None = None


__all__ = [
    "MODE_AUTO",
    "MODE_OFFLINE",
    "MODE_ONLINE",
    "SCORING_MODES",
    "SOURCE_LIVE",
    "SOURCE_NONE",
    "SOURCE_OFFLINE_FIXTURE",
    "STATUS_UNKNOWN",
    "ScoreFinding",
    "ScoreRequest",
    "ScoreResponse",
    "ScoredFinding",
]