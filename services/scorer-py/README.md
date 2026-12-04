# driftguard-scorer

Python FastAPI microservice that enriches DriftGuard findings with OSV.dev
exploit presence and FIRST EPSS exploit probability, combining them into a
single 0-100 composite risk score.

## Layout
- `app/` — FastAPI application package; `app/main.py` exposes the `app` instance.
- `tests/` — pytest suite (currently the `/health` smoke test).
- `pyproject.toml` — setuptools build config plus runtime and dev dependencies.

## Run (port 8020)
uvicorn app.main:app --host 0.0.0.0 --port 8020

## Test
python -m pytest

## Offline fallback
When OSV.dev / FIRST EPSS are unreachable or rate-limited, the service falls
back to deterministic offline fixtures so scores stay reproducible in CI.