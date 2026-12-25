STRIDE_KNOWLEDGE_BASE = {
    "public_api": [
        {
            "stride_category": "Spoofing",
            "threat": "An attacker impersonates a legitimate API client.",
            "countermeasures": [
                "Use OAuth2/OIDC authentication.",
                "Use short-lived, securely validated access tokens.",
                "Apply mutual TLS where appropriate."
            ],
            "likelihood": 3,
            "impact": 4,
            "risk_rationale": "Public endpoints are exposed to identity attacks; unauthorized access could expose protected operations."
        },
        {
            "stride_category": "Denial of Service",
            "threat": "An attacker overwhelms the API with excessive requests.",
            "countermeasures": [
                "Apply rate limiting and request throttling.",
                "Use a Web Application Firewall.",
                "Configure API gateway quotas and monitoring."
            ],
            "likelihood": 4,
            "impact": 4,
            "risk_rationale": "Public APIs can receive automated traffic; service disruption could affect many users."
        }
    ],
    "database_pii": [
        {
            "stride_category": "Information Disclosure",
            "threat": "Sensitive personal information is exposed to unauthorized parties.",
            "countermeasures": [
                "Encrypt sensitive data at rest and in transit.",
                "Use managed key services and key rotation.",
                "Enforce least-privilege database access."
            ],
            "likelihood": 3,
            "impact": 5,
            "risk_rationale": "Database exposure is a significant confidentiality risk because personal data may be highly sensitive."
        },
        {
            "stride_category": "Tampering",
            "threat": "An attacker modifies stored records without authorization.",
            "countermeasures": [
                "Use parameterized database queries.",
                "Restrict write permissions.",
                "Monitor and audit database modifications."
            ],
            "likelihood": 3,
            "impact": 4,
            "risk_rationale": "Unauthorized record changes could compromise data integrity and business operations."
        }
    ],
    "cross_border_data": [
        {
            "stride_category": "Information Disclosure",
            "threat": "Sensitive data is stored or processed in an unauthorized geographic region.",
            "countermeasures": [
                "Apply region-specific storage controls.",
                "Use network and service perimeters.",
                "Enforce geographic access policies and compliance reviews."
            ],
            "likelihood": 2,
            "impact": 5,
            "risk_rationale": "The likelihood depends on deployment configuration, but unauthorized cross-border processing can have serious compliance consequences."
        }
    ],
    "admin_portal": [
        {
            "stride_category": "Elevation of Privilege",
            "threat": "An attacker gains administrative privileges without authorization.",
            "countermeasures": [
                "Require phishing-resistant multi-factor authentication.",
                "Use role-based access control.",
                "Apply just-in-time privileged access."
            ],
            "likelihood": 3,
            "impact": 5,
            "risk_rationale": "Administrative access is a high-value target; compromise could affect the entire application."
        },
        {
            "stride_category": "Repudiation",
            "threat": "An administrator denies performing a sensitive action because reliable audit evidence is unavailable.",
            "countermeasures": [
                "Maintain tamper-evident audit logs.",
                "Send logs to a centralized monitoring system.",
                "Record administrator identity and action details."
            ],
            "likelihood": 2,
            "impact": 3,
            "risk_rationale": "Missing audit evidence can hinder investigations and accountability, although it may not directly compromise the system."
        }
    ]
}
