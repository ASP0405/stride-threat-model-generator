
"""Generate Markdown threat model reports."""

import datetime
import re


def safe_filename(app_name):
    """Convert an application name into a safe filename."""
    filename = re.sub(r"[^a-zA-Z0-9_-]+", "_", app_name.lower())
    return filename.strip("_") or "enterprise_app"


def escape_markdown(value):
    """Escape values used inside Markdown tables."""
    return str(value).replace("|", "\\|").replace("\n", " ")


def generate_report(architecture, findings):
    """Generate a Markdown report from architecture and threat findings."""

    app_name = architecture["application_name"]
    cloud_provider = architecture["cloud_provider"]
    components = architecture["components"]

    lines = [
        f"# STRIDE Threat Model Report: {escape_markdown(app_name)}",
        f"- **Date Generated:** {datetime.date.today()}",
        f"- **Target Environment:** {escape_markdown(cloud_provider)}",
        "- **Methodology:** STRIDE Automated Baseline Assessment",
        "- **Risk Method:** Likelihood × Impact (1–5 each)",
        "",
        "## Identified Threats & Recommended Countermeasures",
        "",
        "| Component | STRIDE Category | Threat | Countermeasures | Likelihood | Impact | Risk Score | Risk Level |",
        "|---|---|---|---|---:|---:|---:|---|",
    ]

    for finding in findings:
        risk = finding["risk"]
        countermeasures = "; ".join(finding["countermeasures"])

        lines.append(
            f"| {escape_markdown(finding['component'])} "
            f"| {escape_markdown(finding['stride_category'])} "
            f"| {escape_markdown(finding['threat'])} "
            f"| {escape_markdown(countermeasures)} "
            f"| {risk['likelihood']} "
            f"| {risk['impact']} "
            f"| {risk['score']} "
            f"| {risk['level']} |"
        )

    if not findings:
        lines.append(
            "| None | None | No threats identified. | "
            "Maintain baseline security controls. | N/A | N/A | N/A | N/A |"
        )

    lines.extend([
        "",
        "## Assessment Summary",
        "",
        f"- **Components assessed:** {len(components)}",
        f"- **Threats identified:** {len(findings)}",
        "",
        "## Important Notes",
        "",
        "- This is a rule-based baseline assessment, not an automatic vulnerability scan.",
        "- Risk scores are illustrative initial estimates, not validated risk measurements.",
        "- Review findings and adjust likelihood and impact for the actual application.",
        "- Countermeasures should be validated against the target cloud environment.",
    ])

    return "\n".join(lines)


def save_report(architecture, findings):
    """Generate and save a Markdown report."""

    filename = (
        f"{safe_filename(architecture['application_name'])}_threat_model.md"
    )

    report = generate_report(architecture, findings)

    with open(filename, "w", encoding="utf-8") as file:
        file.write(report)

    return filename
