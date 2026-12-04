"""Health-endpoint smoke test for the driftguard-scorer scaffold."""

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": "driftguard-scorer",
        "version": "0.1.0",
    }