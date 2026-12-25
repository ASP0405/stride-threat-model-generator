import json
from pathlib import Path

from threat_engine.rules import STRIDE_KNOWLEDGE_BASE
from threat_engine.risk import calculate_risk


def analyze_components(components):
    if not isinstance(components, list):
        raise ValueError("Components must be provided as a list.")

    findings = []

    for component in components:
        if component not in STRIDE_KNOWLEDGE_BASE:
            raise ValueError(f"Unknown component: {component}")

        for threat_data in STRIDE_KNOWLEDGE_BASE[component]:
            risk = calculate_risk(
                threat_data["likelihood"],
                threat_data["impact"],
            )

            findings.append({
                "component": component,
                "stride_category": threat_data["stride_category"],
                "threat": threat_data["threat"],
                "countermeasures": threat_data["countermeasures"],
                "risk": risk,
                "risk_rationale": threat_data["risk_rationale"],
            })

    return findings


def analyze_architecture(components, data_flows=None):
    """Analyze components and data flows crossing trust boundaries."""
    findings = analyze_components(components)

    if data_flows is None:
        data_flows = []

    if not isinstance(data_flows, list):
        raise ValueError("Data flows must be provided as a list.")

    known_components = set(components)

    for index, flow in enumerate(data_flows):
        if not isinstance(flow, dict):
            raise ValueError(f"Data flow {index} must be an object.")

        source = flow.get("source")
        target = flow.get("target")
        crosses_boundary = flow.get("crosses_trust_boundary", False)

        if not isinstance(source, str) or not isinstance(target, str):
            raise ValueError(
                f"Data flow {index} must have string source and target values."
            )

        if source not in known_components:
            raise ValueError(
                f"Data flow {index} references unknown source component: {source}"
            )

        if target not in known_components:
            raise ValueError(
                f"Data flow {index} references unknown target component: {target}"
            )

        if source == target:
            raise ValueError(
                f"Data flow {index} cannot connect a component to itself."
            )

        if not isinstance(crosses_boundary, bool):
            raise ValueError(
                f"Data flow {index} crosses_trust_boundary must be a boolean."
            )

        if not crosses_boundary:
            continue

        risk = calculate_risk(3, 4)

        findings.append({
            "finding_type": "data_flow",
            "component": f"{source} -> {target}",
            "source_component": source,
            "target_component": target,
            "stride_category": "Information Disclosure",
            "threat": (
                f"Sensitive data flowing from {source} to {target} "
                "may be exposed while crossing a trust boundary."
            ),
            "countermeasures": [
                "Encrypt data in transit using TLS.",
                "Authenticate and authorize both sides of the connection.",
                "Validate incoming data at the trust boundary.",
                "Log and monitor sensitive cross-boundary data transfers.",
            ],
            "risk": risk,
            "risk_rationale": (
                "Crossing a trust boundary increases exposure to untrusted "
                "systems. The likelihood and impact are illustrative estimates "
                "that require architecture-specific review."
            ),
        })

    return findings


def load_architecture(file_path):
    path = Path(file_path)

    try:
        with path.open("r", encoding="utf-8") as file:
            architecture = json.load(file)
    except json.JSONDecodeError as error:
        raise ValueError(f"Invalid JSON file: {error}") from error

    if not isinstance(architecture, dict):
        raise ValueError("Architecture must be a JSON object.")

    required_fields = ["application_name", "cloud_provider", "components"]

    for field in required_fields:
        if field not in architecture:
            raise ValueError(f"Missing required field: {field}")

    for field in ["application_name", "cloud_provider"]:
        if not isinstance(architecture[field], str) or not architecture[field].strip():
            raise ValueError(f"{field} must be a non-empty string.")

    components = architecture["components"]

    if not isinstance(components, list):
        raise ValueError("Components must be a list.")

    if not all(isinstance(item, str) for item in components):
        raise ValueError("Every component must be a string.")

    if len(components) != len(set(components)):
        raise ValueError("Duplicate components are not allowed.")

    try:
        analyze_components(components)
    except ValueError as error:
        if str(error).startswith("Unknown component:"):
            component = str(error).split(": ", 1)[1]
            raise ValueError(
                f"Unknown architecture component: {component}"
            ) from error
        raise

    return architecture
