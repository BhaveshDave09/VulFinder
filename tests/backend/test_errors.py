"""Tests for centralized FastAPI error handling."""

from fastapi.testclient import TestClient


def test_app_error_returns_structured_json(client: TestClient) -> None:
    response = client.get("/api/v1/_test/app-error")
    assert response.status_code == 403
    body = response.json()
    assert body["error"]["code"] == "TEST_FORBIDDEN"
    assert body["error"]["message"] == "Forbidden test error"
    assert body["error"]["request_id"]


def test_unexpected_error_hides_internal_details(client: TestClient) -> None:
    response = client.get("/api/v1/_test/crash")
    assert response.status_code == 500
    body = response.json()
    assert body["error"]["code"] == "INTERNAL_SERVER_ERROR"
    assert "sensitive internal detail" not in response.text


def test_not_found_returns_structured_json(client: TestClient) -> None:
    response = client.get("/api/v1/does-not-exist")
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "HTTP_404"
