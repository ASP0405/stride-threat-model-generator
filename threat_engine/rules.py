
"""STRIDE threat rules and recommended security countermeasures."""

STRIDE_KNOWLEDGE_BASE = {
    "public_api": [
        {
            "stride_category": "Spoofing",
            "threat": "An attacker may impersonate a legitimate API user.",
            "countermeasures": [
                "Use OAuth2/OIDC authentication.",
                "Use short-lived JWT tokens.",
                "Consider mutual TLS for service-to-service communication.",
            ],
        },
        {
            "stride_category": "Denial of Service",
            "threat": "An attacker may overwhelm the public API with requests.",
            "countermeasures": [
                "Apply rate limiting.",
                "Use a Web Application Firewall.",
                "Configure API gateway quotas.",
            ],
        },
    ],
    "database_pii": [
        {
            "stride_category": "Information Disclosure",
            "threat": "Sensitive personal information may be exposed.",
            "countermeasures": [
                "Encrypt sensitive data at rest.",
                "Use TLS for data in transit.",
                "Apply least-privilege database access.",
            ],
        },
        {
            "stride_category": "Tampering",
            "threat": "An attacker may modify stored database records.",
            "countermeasures": [
                "Use parameterized SQL queries.",
                "Maintain immutable audit logs.",
                "Monitor database activity.",
            ],
        },
    ],
    "cross_border_data": [
        {
            "stride_category": "Information Disclosure",
            "threat": "Cross-border data transfers may expose sensitive information or violate data residency requirements.",
            "countermeasures": [
                "Use regional storage and network controls.",
                "Apply geographic access restrictions.",
                "Review applicable data residency requirements.",
            ],
        },
    ],
    "admin_portal": [
        {
            "stride_category": "Elevation of Privilege",
            "threat": "An attacker may gain unauthorized administrative privileges.",
            "countermeasures": [
                "Require phishing-resistant multi-factor authentication.",
                "Use role-based access control.",
                "Apply just-in-time privileged access.",
            ],
        },
        {
            "stride_category": "Repudiation",
            "threat": "An administrator may deny performing a sensitive action.",
            "countermeasures": [
                "Maintain tamper-evident audit logs.",
                "Record administrator actions.",
                "Forward security logs to a monitoring system.",
            ],
        },
    ],
}
