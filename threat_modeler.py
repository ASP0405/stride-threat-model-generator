import datetime

# 1. A dictionary storing STRIDE rules and countermeasures based on architecture components
STRIDE_KNOWLEDGE_BASE = {
    "public_api": [
        {
            "category": "Spoofing",
            "threat": "Unauthorized caller impersonating a legitimate client on public API endpoints.",
            "countermeasure": "Enforce OAuth 2.0 / OIDC with short-lived JWT tokens and Mutual TLS (mTLS)."
        },
        {
            "category": "Denial of Service (DoS)",
            "threat": "API flooding or resource exhaustion from unauthenticated traffic.",
            "countermeasure": "Deploy Cloud Armor / WAF with strict rate-limiting and API Gateway quotas."
        }
    ],
    "database_pii": [
        {
            "category": "Information Disclosure",
            "threat": "Exposure of sensitive customer/PII data at rest or via misconfigured DB access.",
            "countermeasure": "Enable envelope encryption using Cloud KMS (CMEK), TLS 1.3 in transit, and strict IAM least-privilege roles."
        },
        {
            "category": "Tampering",
            "threat": "Unauthorized modification of critical transaction or customer records.",
            "countermeasure": "Enable immutable audit logging, parameterized queries, and database activity monitoring."
        }
    ],
    "cross_border_data": [
        {
            "category": "Information Disclosure / Compliance",
            "threat": "Cross-jurisdictional data leakage violating regional data residency rules.",
            "countermeasure": "Enforce regional VPC Service Controls, isolated storage buckets/schemas per region, and geo-fenced IAM policies."
        }
    ],
    "admin_portal": [
        {
            "category": "Elevation of Privilege",
            "threat": "Compromised standard user gaining administrative privileges.",
            "countermeasure": "Enforce phishing-resistant MFA, Just-In-Time (JIT) Privileged Access Management, and strict RBAC."
        },
        {
            "category": "Repudiation",
            "threat": "Admin denies performing a high-risk configuration or data change.",
            "countermeasure": "Stream tamper-evident admin audit logs to a centralized SIEM with alerts on privilege changes."
        }
    ]
}

def ask_yes_no(question):
    """Helper function to get a simple y/n answer from the user."""
    while True:
        answer = input(f"{question} (y/n): ").strip().lower()
        if answer in ["y", "yes"]:
            return True
        elif answer in ["n", "no"]:
            return False
        print("Please type 'y' for yes or 'n' for no.")

def generate_threat_model():
    print("\n=== Automated STRIDE Threat Model Generator ===\n")
    app_name = input("Enter Application Name: ").strip() or "Enterprise-App"
    cloud_provider = input("Target Cloud (GCP / Azure / AWS / Multi-Cloud): ").strip() or "GCP"

    selected_components = []
    if ask_yes_no("1. Does the app expose external/public APIs?"):
        selected_components.append("public_api")
    if ask_yes_no("2. Does it store sensitive PII or financial data in a database?"):
        selected_components.append("database_pii")
    if ask_yes_no("3. Does it handle multi-region / cross-border data segregation?"):
        selected_components.append("cross_border_data")
    if ask_yes_no("4. Does it include an internal admin or privileged operations portal?"):
        selected_components.append("admin_portal")

    # Build the Markdown report
    report_lines = [
        f"# STRIDE Threat Model Report: {app_name}",
        f"- **Date Generated:** {datetime.date.today()}",
        f"- **Target Environment:** {cloud_provider}",
        f"- **Methodology:** STRIDE Automated Baseline Assessment\n",
        "## Identified Threats & Recommended Countermeasures\n",
        "| STRIDE Category | Identified Threat | Recommended Security Countermeasure |",
        "| :--- | :--- | :--- |"
    ]

    threat_count = 0
    for comp in selected_components:
        for item in STRIDE_KNOWLEDGE_BASE[comp]:
            report_lines.append(f"| **{item['category']}** | {item['threat']} | {item['countermeasure']} |")
            threat_count += 1

    if threat_count == 0:
        report_lines.append("| None | No high-risk external components selected. | Maintain baseline hardening and logging. |")

    output_filename = f"{app_name.lower().replace(' ', '_')}_threat_model.md"
    with open(output_filename, "w", encoding="utf-8") as file:
        file.write("\n".join(report_lines))

    print(f"\nSuccess! Identified {threat_count} threats.")
    print(f"Report saved to: {output_filename}\n")

if __name__ == "__main__":
    generate_threat_model()