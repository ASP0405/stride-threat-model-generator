from threat_engine.analyzer import analyze_components
from threat_engine.report import generate_report


def test_threats_have_different_risk_scores():
    findings = analyze_components([
        "public_api",
        "database_pii",
        "admin_portal"
    ])

    scores = {finding["risk"]["score"] for finding in findings}
    assert len(scores) > 1


def test_every_finding_has_risk_rationale():
    findings = analyze_components([
        "public_api",
        "database_pii",
        "cross_border_data",
        "admin_portal"
    ])

    assert all(finding["risk_rationale"] for finding in findings)


def test_all_six_stride_categories_are_present():
    findings = analyze_components([
        "public_api",
        "database_pii",
        "cross_border_data",
        "admin_portal"
    ])

    categories = {finding["stride_category"] for finding in findings}

    assert categories == {
        "Spoofing",
        "Denial of Service",
        "Information Disclosure",
        "Tampering",
        "Elevation of Privilege",
        "Repudiation"
    }


def test_report_contains_risk_rationale():
    architecture = {
        "application_name": "Test Application",
        "cloud_provider": "GCP",
        "components": ["public_api"]
    }

    findings = analyze_components(["public_api"])
    report = generate_report(architecture, findings)

    assert "Risk rationale" in report
    assert "Likelihood" in report
    assert "Impact" in report
    assert "predefined estimates" in report
