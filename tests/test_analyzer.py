from threat_engine.analyzer import load_architecture
import pytest

from threat_engine.analyzer import analyze_components


def test_analyzer_finds_public_api_threats():
    results = analyze_components(["public_api"])

    assert len(results) == 2


def test_analyzer_returns_risk_scores():
    results = analyze_components(["public_api"])

    for result in results:
        assert "risk" in result
        assert result["risk"]["score"] == result["risk"]["likelihood"] * result["risk"]["impact"]
        assert result["risk"]["level"] in {"High", "Critical"}


def test_analyzer_rejects_unknown_component():
    with pytest.raises(ValueError):
        analyze_components(["unknown_component"])


def test_analyzer_finds_all_seven_threats():
    components = [
        "public_api",
        "database_pii",
        "cross_border_data",
        "admin_portal",
    ]

    results = analyze_components(components)

    assert len(results) == 7


def test_analyzer_returns_empty_list_for_no_components():
    results = analyze_components([])

    assert results == []


def test_load_valid_architecture():
    architecture = load_architecture("examples/banking_api.json")

    assert architecture["application_name"] == "Banking API"
    assert architecture["cloud_provider"] == "GCP"
    assert len(architecture["components"]) == 3


def test_load_architecture_rejects_unknown_component(tmp_path):
    architecture_file = tmp_path / "invalid.json"

    architecture_file.write_text(
        '{"application_name": "Test", '
        '"cloud_provider": "GCP", '
        '"components": ["unknown_component"]}',
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="Unknown architecture component"):
        load_architecture(architecture_file)
