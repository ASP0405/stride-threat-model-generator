
"""STRIDE Threat Model Generator CLI."""

import argparse

from threat_engine.analyzer import analyze_components, load_architecture
from threat_engine.report import save_report


def ask_yes_no(question):
    """Get a validated yes/no answer."""
    while True:
        answer = input(f"{question} (y/n): ").strip().lower()

        if answer in ("y", "yes"):
            return True
        if answer in ("n", "no"):
            return False

        print("Please type 'y' for yes or 'n' for no.")


def get_interactive_architecture():
    """Collect architecture information interactively."""

    print("\n=== Automated STRIDE Threat Model Generator ===\n")

    app_name = input("Enter Application Name: ").strip() or "Enterprise-App"

    cloud_provider = (
        input("Target Cloud (GCP / Azure / AWS / Multi-Cloud): ").strip()
        or "GCP"
    )

    component_questions = [
        ("public_api", "1. Does the app expose external/public APIs?"),
        ("database_pii", "2. Does it store sensitive PII or financial data in a database?"),
        ("cross_border_data", "3. Does it handle multi-region / cross-border data segregation?"),
        ("admin_portal", "4. Does it include an internal admin or privileged operations portal?"),
    ]

    components = []

    for component, question in component_questions:
        if ask_yes_no(question):
            components.append(component)

    return {
        "application_name": app_name,
        "cloud_provider": cloud_provider,
        "components": components,
    }


def run_analysis(architecture):
    """Analyze architecture and generate a report."""

    findings = analyze_components(architecture["components"])

    filename = save_report(architecture, findings)

    print(f"\nSuccess! Identified {len(findings)} threats.")
    print(f"Report saved to: {filename}\n")


def main():
    """Run the CLI application."""

    parser = argparse.ArgumentParser(
        description="Automated STRIDE Threat Model Generator"
    )

    parser.add_argument(
        "--input",
        help="Path to a JSON architecture file",
    )

    args = parser.parse_args()

    if args.input:
        architecture = load_architecture(args.input)
    else:
        architecture = get_interactive_architecture()

    run_analysis(architecture)


if __name__ == "__main__":
    main()
