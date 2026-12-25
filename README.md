# STRIDE Threat Model Generator

A Python-based, rule-driven security threat modeling tool that identifies potential STRIDE threats from application architecture components and generates Markdown threat assessment reports.

## Features

- **STRIDE threat identification:** Identifies threat scenarios associated with selected architecture components.
- **Security countermeasures:** Provides recommended mitigations for each identified threat.
- **Risk scoring:** Calculates illustrative risk scores using likelihood × impact.
- **JSON architecture input:** Loads and validates architecture definitions from JSON files.
- **Interactive CLI:** Collects architecture information through terminal prompts.
- **Markdown reports:** Generates structured threat model reports.
- **Automated testing:** Uses pytest to verify core functionality.

## Architecture

```text
stride-threat-model-generator/
├── threat_engine/
│   ├── __init__.py
│   ├── rules.py
│   ├── analyzer.py
│   ├── risk.py
│   └── report.py
├── tests/
│   ├── test_rules.py
│   ├── test_analyzer.py
│   └── test_report.py
├── examples/
│   └── banking_api.json
├── docs/
├── threat_modeler.py
├── requirements.txt
└── pytest.ini
```

## Requirements

- Python 3.10 or newer
- pip

## Installation

Clone the repository:

```bash
git clone https://github.com/ASP0405/stride-threat-model-generator.git
cd stride-threat-model-generator
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

### Interactive mode

```bash
python threat_modeler.py
```

Answer the questions about your application architecture. The tool generates a Markdown threat report.

### JSON input mode

```bash
python threat_modeler.py --input examples/banking_api.json
```

Example architecture:

```json
{
  "application_name": "Banking API",
  "cloud_provider": "GCP",
  "components": [
    "public_api",
    "database_pii",
    "admin_portal"
  ]
}
```

## Run tests

```bash
pytest -v
```

## Current scope and limitations

- The tool performs rule-based threat identification, not automatic vulnerability scanning.
- Risk scores currently use illustrative default likelihood and impact values.
- Cloud provider selection is recorded but does not yet customize threat rules.
- Analysis is based on predefined architecture components rather than a complete data-flow diagram.

## Roadmap

- [x] Modular STRIDE threat knowledge base
- [x] Threat analysis engine
- [x] Initial risk scoring
- [x] Interactive CLI
- [x] JSON architecture input
- [x] Markdown report generation
- [x] Automated tests
- [ ] Threat-specific risk assessment
- [ ] Data-flow diagrams and trust boundaries
- [ ] Cloud-specific security recommendations
- [ ] FastAPI backend
- [ ] React and TypeScript frontend
- [ ] Docker and CI/CD integration

## Disclaimer

This project is an educational security engineering tool. Generated findings are baseline recommendations and should be reviewed by qualified security professionals before being used in production decisions.