
from pathlib import Path

from threat_engine.analyzer import analyze_components
from threat_engine.report import generate_report, save_report, safe_filename


def test_report_contains_application_information():
    architecture = {
        "application_name": "Banking API",
        "cloud_provider": "GCP",
        "components": ["public_api"],
    }

    findings = analyze_components(architecture["components"])
    report = generate_report(architecture, findings)

    assert "# STRIDE Threat Model Report: Banking API" in report
    assert "GCP" in report
    assert "Total threats identified:** 2" in report


def test_report_contains_risk_information():
    architecture = {
        "application_name": "Banking API",
        "cloud_provider": "GCP",
        "components": ["public_api"],
    }

    findings = analyze_components(architecture["components"])
    report = generate_report(architecture, findings)

    assert "Risk Score" in report
    assert "High" in report and "Critical" in report
    assert "Countermeasures" in report


def test_report_is_saved_successfully(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    architecture = {
        "application_name": "Banking API",
        "cloud_provider": "GCP",
        "components": ["public_api"],
    }

    findings = analyze_components(architecture["components"])
    filename = save_report(architecture, findings)

    report_file = Path(filename)

    assert report_file.exists()
    assert report_file.name == "banking_api_threat_model.md"


def test_safe_filename():
    assert safe_filename("My Banking App") == "my_banking_app"
    assert safe_filename("!!!") == "enterprise_app"
