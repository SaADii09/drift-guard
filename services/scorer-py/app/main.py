"""DriftGuard EPSS/OSV risk scorer service.

Step 5 will implement the OSV.dev exploit-presence lookup and the FIRST EPSS
probability lookup used to enrich scanner findings into a 0-100 composite
score, together with a deterministic offline fixture fallback so scoring
stays reproducible when the external APIs are unreachable or rate-limited.

This scaffold only exposes the liveness endpoint the rest of the stack and
the free-tier cold-start banner can ping.
"""

from __future__ import annotations

import uvicorn
from fastapi import FastAPI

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


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8020)