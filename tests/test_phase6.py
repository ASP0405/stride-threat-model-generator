import pytest
from fastapi.testclient import TestClient

from backend.main import app
from threat_engine.analyzer import analyze_architecture


client = TestClient(app)


def test_analysis_without_flows_preserves_original_findings():
    findings = analyze_architecture([
        "public_api",
        "database_pii",
        "admin_portal",
    ])

    assert len(findings) == 6
    assert all("finding_type" not in finding for finding in findings)


def test_normal_data_flow_does_not_add_extra_threat():
    findings = analyze_architecture(
        ["public_api", "database_pii"],
        [{
            "source": "public_api",
            "target": "database_pii",
            "crosses_trust_boundary": False,
        }],
    )

    assert len(findings) == 4
    assert not any(
        finding.get("finding_type") == "data_flow"
        for finding in findings
    )


def test_trust_boundary_crossing_adds_data_flow_threat():
    findings = analyze_architecture(
        ["public_api", "database_pii"],
        [{
            "source": "public_api",
            "target": "database_pii",
            "crosses_trust_boundary": True,
        }],
    )

    assert len(findings) == 5

    flow_findings = [
        finding for finding in findings
        if finding.get("finding_type") == "data_flow"
    ]

    assert len(flow_findings) == 1

    finding = flow_findings[0]

    assert finding["source_component"] == "public_api"
    assert finding["target_component"] == "database_pii"
    assert finding["stride_category"] == "Information Disclosure"
    assert finding["risk"]["score"] == 12
    assert finding["countermeasures"]


def test_flow_rejects_unknown_source():
    with pytest.raises(ValueError, match="unknown source component"):
        analyze_architecture(
            ["database_pii"],
            [{
                "source": "unknown_component",
                "target": "database_pii",
                "crosses_trust_boundary": True,
            }],
        )


def test_flow_rejects_unknown_target():
    with pytest.raises(ValueError, match="unknown target component"):
        analyze_architecture(
            ["public_api"],
            [{
                "source": "public_api",
                "target": "unknown_component",
                "crosses_trust_boundary": True,
            }],
        )


def test_flow_rejects_self_connection():
    with pytest.raises(ValueError, match="cannot connect a component to itself"):
        analyze_architecture(
            ["public_api"],
            [{
                "source": "public_api",
                "target": "public_api",
                "crosses_trust_boundary": True,
            }],
        )


def test_api_accepts_trust_boundary_flow():
    response = client.post(
        "/api/v1/analyze",
        json={
            "application_name": "Banking API",
            "cloud_provider": "GCP",
            "components": ["public_api", "database_pii"],
            "data_flows": [{
                "source": "public_api",
                "target": "database_pii",
                "crosses_trust_boundary": True,
            }],
        },
    )

    assert response.status_code == 200

    data = response.json()

    assert data["components_analyzed"] == 2
    assert data["data_flows_analyzed"] == 1
    assert data["trust_boundary_crossings"] == 1
    assert data["total_threats"] == 5
    assert any(
        finding.get("finding_type") == "data_flow"
        for finding in data["findings"]
    )


def test_api_rejects_flow_referencing_missing_component():
    response = client.post(
        "/api/v1/analyze",
        json={
            "application_name": "Banking API",
            "cloud_provider": "GCP",
            "components": ["public_api"],
            "data_flows": [{
                "source": "public_api",
                "target": "database_pii",
                "crosses_trust_boundary": True,
            }],
        },
    )

    assert response.status_code == 422
