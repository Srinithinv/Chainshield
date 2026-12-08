"""Phase 1 health endpoint test."""

from fastapi.testclient import TestClient


def test_health_endpoint_returns_ok(client: TestClient) -> None:
    """Health check should succeed even when all optional modules are disabled."""
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["phase"] == "phase-8-complete"
    assert payload["storage_ready"] is True
    assert payload["optional_modules"] == {
        "ml": True,
        "validation": True,
        "blockchain": True,
        "pqc": True,
        "quantum": True,
    }
