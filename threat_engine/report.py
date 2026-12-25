import re
from datetime import date
from pathlib import Path


def safe_filename(name):
    filename = re.sub(r"[^a-zA-Z0-9_-]+", "_", name.strip().lower())
    filename = filename.strip("_")
    return filename or "enterprise_app"


def escape_markdown(value):
    return str(value).replace("|", "\\|").replace("\n", " ")


def generate_report(architecture, findings):
    application_name = escape_markdown(architecture["application_name"])
    cloud_provider = escape_markdown(architecture["cloud_provider"])

    lines = [
        f"# STRIDE Threat Model Report: {application_name}",
        "",
        f"- **Assessment date:** {date.today().isoformat()}",
        f"- **Cloud provider:** {cloud_provider}",
        "- **Assessment method:** Rule-based STRIDE analysis",
        "- **Risk calculation:** Likelihood × Impact (each scored 1–5)",
        "",
        "## Threat findings",
        "",
        "| Component | STRIDE | Threat | Likelihood | Impact | Risk Score | Level |",
        "|---|---|---|---:|---:|---:|---|"
    ]

    for finding in findings:
        risk = finding["risk"]
        lines.append(
            f"| {escape_markdown(finding['component'])} "
            f"| {escape_markdown(finding['stride_category'])} "
            f"| {escape_markdown(finding['threat'])} "
            f"| {risk['likelihood']} "
            f"| {risk['impact']} "
            f"| {risk['score']} "
            f"| {risk['level']} |"
        )

        lines.extend([
            "",
            f"**Risk rationale:** {finding['risk_rationale']}",
            "",
            "**Suggested countermeasures:**"
        ])

        for measure in finding["countermeasures"]:
            lines.append(f"- {measure}")

    lines.extend([
        "",
        "## Assessment summary",
        "",
        f"- **Total threats identified:** {len(findings)}",
        f"- **Components assessed:** {len(architecture['components'])}",
        "",
        "## Methodology and limitations",
        "",
        "Risk values are predefined estimates for this example rule set. "
        "They are not measured probabilities or a substitute for security review.",
        "",
        "This tool identifies potential threats based on selected architecture "
        "components. It does not scan code, discover vulnerabilities, or "
        "automatically validate deployed infrastructure.",
        "",
        "Countermeasures are suggestions and should be reviewed against the "
        "application's actual architecture, requirements, and threat environment.",
        ""
    ])

    return "\n".join(lines)


def save_report(architecture, findings):
    filename = safe_filename(architecture["application_name"])
    output_path = Path(f"{filename}_threat_model.md")
    output_path.write_text(
        generate_report(architecture, findings),
        encoding="utf-8"
    )
    print(f"Threat model saved to: {output_path}")
    print(f"Total threats identified: {len(findings)}")
    return output_path
