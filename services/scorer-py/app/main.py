"""DriftGuard EPSS/OSV risk scorer service.

Enriches scanner findings with OSV.dev exploit presence and the FIRST EPSS
exploit probability, combining them into a 0-100 composite score
(``app/scoring.py``) with a deterministic offline fixture fallback
(``app/enrichment.py``) so scoring stays reproducible when the external APIs
are unreachable or rate-limited.

Endpoints:
* ``GET  /health``          — liveness probe (open, no telemetry).
* ``POST /score/findings``  — score a batch of scanner findings.

Input shape matches the ``Finding`` struct emitted by ``services/scanner-rs``:
``rule_id``, ``severity``, ``message``, ``resource``, ``file``, ``line``,
``remediation`` (``file``/``line``/``remediation`` optional), plus the optional
``vuln_ids`` list the scorer needs for enrichment.
"""

from __future__ import annotations

import uvicorn
from fastapi import FastAPI, HTTPException

from app.enrichment import (
    EnrichmentResult,
    EnrichmentError,
    MODE_USED_OFFLINE,
    enrich,
    resolve_signals,
)
from app.models import (
    ScoreFinding,
    ScoreRequest,
    ScoreResponse,
    ScoredFinding,
)
from app.scoring import composite_score, risk_band

app = FastAPI(
    title="driftguard-scorer",
    version="0.1.0",
    # Disable FastAPI's built-in OpenTelemetry request middleware: the
    # current fastapi release is incompatible with the opentelemetry-api
    # logging signature (get_logger()) on the request path, and a
    # deterministic scoring service needs no request telemetry.
    telemetry={"tracing": False, "metrics": False, "logs": False},
)


@app.get("/health")
def health() -> dict[str, str]:
    """Liveness probe: confirms the scorer service is up."""
    return {"status": "ok", "service": "driftguard-scorer", "version": "0.1.0"}


def _score_one(
    finding: ScoreFinding, enrichment_result: EnrichmentResult
) -> ScoredFinding:
    """Score one finding against an already-computed enrichment result.

    The enrichment signals for the finding's ``vuln_ids`` collapse into a
    single (probability, status, source) triple via ``enrichment.resolve_signals``:
    worst probability wins, strongest exploit status wins, and
    ``enrichment_source`` is ``"live"`` / ``"offline_fixture"`` / ``"none"``.
    """
    epss, osv_status, source = resolve_signals(finding.vuln_ids, enrichment_result)
    score = composite_score(finding.severity, epss, osv_status)
    return ScoredFinding(
        **finding.model_dump(),
        exploit_probability=epss,
        osv_exploit_status=osv_status,
        composite_risk_score=score,
        risk_band=risk_band(score),
        enrichment_source=source,
    )


@app.post("/score/findings", response_model=ScoreResponse)
async def score_findings(request: ScoreRequest) -> ScoreResponse:
    """Enrich and score a batch of scanner findings.

    Behaviour:
    * ``findings`` must be a non-empty list; an empty list is a 422.
    * ``mode`` selects ``auto`` (live with offline fixture fallback),
      ``online`` (live only; an upstream failure answers 503), or
      ``offline`` (fixtures only, never touches the network).
    * Response order mirrors the request order — no sorting is applied.
    * Findings with no ``vuln_ids`` keep their severity base score, with
      ``enrichment_source == "none"`` and null enrichment signals.
    * Every validation error (unknown severity, unknown mode, wrong types,
      empty batch) is FastAPI's standard 422.
    """
    vuln_ids = [
        vuln_id
        for finding in request.findings
        for vuln_id in finding.vuln_ids
    ]
    try:
        enrichment_result = await enrich(vuln_ids, mode=request.mode)
    except EnrichmentError as exc:
        # Strict "online" mode surfaces an upstream outage as a 503 with the
        # upstream detail instead of silently substituting offline fixtures.
        raise HTTPException(status_code=503, detail=str(exc)) from exc

    scored = [_score_one(finding, enrichment_result) for finding in request.findings]
    snapshot_note = (
        enrichment_result.snapshot_note
        if enrichment_result.mode_used == MODE_USED_OFFLINE
        else None
    )
    return ScoreResponse(
        findings=scored,
        scored_count=len(scored),
        mode_used=enrichment_result.mode_used,
        snapshot_note=snapshot_note,
    )


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8020)