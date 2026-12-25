
"""Analyze architecture components and load JSON architecture files."""

import json
from pathlib import Path

from threat_engine.rules import STRIDE_KNOWLEDGE_BASE
from threat_engine.risk import calculate_risk


def analyze_components(components):
    """Identify threats and assign an initial risk assessment."""
    findings = []

    for component in components:
        if component not in STRIDE_KNOWLEDGE_BASE:
            raise ValueError(f"Unknown architecture component: {component}")

        for threat in STRIDE_KNOWLEDGE_BASE[component]:
            likelihood = 3
            impact = 3

            risk = calculate_risk(likelihood, impact)

            findings.append({
                "component": component,
                "stride_category": threat["stride_category"],
                "threat": threat["threat"],
                "countermeasures": threat["countermeasures"],
                "risk": risk,
            })

    return findings


def load_architecture(file_path):
    """Load and validate architecture information from a JSON file."""
    path = Path(file_path)

    try:
        with path.open("r", encoding="utf-8") as file:
            architecture = json.load(file)
    except FileNotFoundError:
        raise FileNotFoundError(f"Architecture file not found: {path}")
    except json.JSONDecodeError as error:
        raise ValueError(f"Invalid JSON architecture file: {error}") from error

    if not isinstance(architecture, dict):
        raise ValueError("Architecture must be a JSON object.")

    required_fields = ["application_name", "cloud_provider", "components"]

    for field in required_fields:
        if field not in architecture:
            raise ValueError(f"Missing required field: {field}")

    if not isinstance(architecture["application_name"], str) or not architecture["application_name"].strip():
        raise ValueError("application_name must be a non-empty string.")

    if not isinstance(architecture["cloud_provider"], str) or not architecture["cloud_provider"].strip():
        raise ValueError("cloud_provider must be a non-empty string.")

    components = architecture["components"]

    if not isinstance(components, list):
        raise ValueError("components must be a list.")

    if not all(isinstance(component, str) for component in components):
        raise ValueError("Every component must be a string.")

    # Reuse the analyzer to validate component names.
    analyze_components(components)

    return architecture
