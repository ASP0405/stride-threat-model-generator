from fastapi.testclient import TestClient

from backend.main import app

client = TestClient(app)


def test_health_endpoint():
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_components_endpoint():
    response = client.get("/api/v1/components")

    assert response.status_code == 200
    assert response.json()["total_components"] == 4


def test_analyze_endpoint():
    response = client.post(
        "/api/v1/analyze",
        json={
            "application_name": "Banking API",
            "cloud_provider": "GCP",
            "components": [
                "public_api",
                "database_pii",
                "admin_portal",
            ],
        },
    )

    assert response.status_code == 200

    data = response.json()

    assert data["total_threats"] == 6
    assert len(data["findings"]) == 6
    assert "markdown_report" in data
    assert "Critical" in data["risk_summary"]


def test_unknown_component_is_rejected():
    response = client.post(
        "/api/v1/analyze",
        json={
            "application_name": "Test App",
            "cloud_provider": "GCP",
            "components": ["unknown_component"],
        },
    )

    assert response.status_code == 422


def test_empty_components_are_rejected():
    response = client.post(
        "/api/v1/analyze",
        json={
            "application_name": "Test App",
            "cloud_provider": "GCP",
            "components": [],
        },
    )

    assert response.status_code == 422


def test_duplicate_components_are_rejected():
    response = client.post(
        "/api/v1/analyze",
        json={
            "application_name": "Test App",
            "cloud_provider": "GCP",
            "components": ["public_api", "public_api"],
        },
    )

    assert response.status_code == 422
