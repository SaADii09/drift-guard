"""Deterministic composite risk scoring for DriftGuard findings.

Pure functions only: no I/O, no network, no clock, no randomness. The same
inputs always produce the same score, which is what keeps the scorer
reproducible in CI and on the free tier whenever the live OSV.dev / FIRST EPSS
APIs are unreachable or rate-limited.

Score model (documented, intentionally simple and explainable):

    composite = severity_base + epss_bonus + exploit_bonus   (clamped 0..100)

* ``severity_base`` — the static severity the Rust scanner already assigned,
  taken from :data:`SEVERITY_BASE`. A finding with no enrichment at all still
  scores, so scoring degrades gracefully instead of returning nothing.
* ``epss_bonus`` — ``round(epss * EPSS_BONUS_SCALE)``. FIRST's EPSS
  probability is a 0..1 value, so this contributes at most 20 points.
  ``epss`` of ``None`` (unknown) contributes nothing.
* ``exploit_bonus`` — ``KNOWN_EXPLOITED_BONUS`` when, and only when, the
  OSV-derived exploit status is exactly ``"known_exploited"``. Statuses such as
  ``"no_known_exploit"``, ``"unknown"`` or ``None`` contribute nothing.

The final score is clamped to :data:`MIN_SCORE`..:data:`MAX_SCORE` so no
combination of signals can escape the 0-100 contract.
"""

from __future__ import annotations

# Severity base points. Values mirror the severity ordering the Rust scanner
# uses (Critical > High > Medium > Low) and are the floor of every score.
SEVERITY_BASE: dict[str, int] = {
    "Critical": 90,
    "High": 75,
    "Medium": 50,
    "Low": 25,
}

# EPSS bonus scale: a FIRST EPSS probability of 1.0 adds 20 points.
EPSS_BONUS_SCALE = 20

# Extra points for a vulnerability with a known-exploited status.
KNOWN_EXPLOITED_BONUS = 10

# The only OSV-derived status that earns the exploit bonus.
KNOWN_EXPLOITED_STATUS = "known_exploited"

MIN_SCORE = 0
MAX_SCORE = 100

# Risk band cut-offs (inclusive lower bounds).
RISK_BAND_CRITICAL_MIN = 80
RISK_BAND_HIGH_MIN = 60
RISK_BAND_MEDIUM_MIN = 35

# Band names, ordered from mild to severe.
RISK_BAND_ORDER: tuple[str, ...] = ("low", "medium", "high", "critical")


def severity_base(severity: str) -> int:
    """Return the base score for a severity name.

    Raises:
        ValueError: if ``severity`` is not one of the known severity names.
            Callers (the API layer) surface this as a 422 validation error.
    """
    try:
        return SEVERITY_BASE[severity]
    except KeyError:
        known = ", ".join(SEVERITY_BASE)
        raise ValueError(
            f"unknown severity {severity!r}; expected one of: {known}"
        ) from None


def composite_score(
    severity: str,
    epss: float | None,
    osv_status: str | None,
) -> int:
    """Compute the 0-100 composite risk score for one finding.

    Args:
        severity: scanner severity, one of ``SEVERITY_BASE`` keys.
        epss: FIRST EPSS exploit probability in 0..1, or ``None`` when unknown.
        osv_status: OSV-derived exploit status, or ``None`` when no
            vulnerability ids were supplied for the finding.

    Returns:
        The composite score clamped to :data:`MIN_SCORE`..:data:`MAX_SCORE`.

    Raises:
        ValueError: for an unknown severity name.
    """
    score = severity_base(severity)

    if epss is not None:
        # Clamp first so out-of-range upstream data cannot distort the bonus
        # (the final clamp would hide the error rather than bound it).
        bounded_epss = min(1.0, max(0.0, float(epss)))
        # Python's round() is round-half-to-even; that is deliberate so the
        # bonus is a pure, side-effect-free function of the input.
        score += round(bounded_epss * EPSS_BONUS_SCALE)

    if osv_status == KNOWN_EXPLOITED_STATUS:
        score += KNOWN_EXPLOITED_BONUS

    return int(min(MAX_SCORE, max(MIN_SCORE, score)))


def risk_band(score: int) -> str:
    """Map a composite score onto a coarse risk band.

    ``>=80`` critical, ``>=60`` high, ``>=35`` medium, otherwise low.
    """
    if score >= RISK_BAND_CRITICAL_MIN:
        return "critical"
    if score >= RISK_BAND_HIGH_MIN:
        return "high"
    if score >= RISK_BAND_MEDIUM_MIN:
        return "medium"
    return "low"