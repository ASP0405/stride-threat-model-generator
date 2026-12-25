# STRIDE Threat Model Report: Banking API
- **Date Generated:** 2026-12-25
- **Target Environment:** GCP
- **Methodology:** STRIDE Automated Baseline Assessment
- **Risk Method:** Likelihood × Impact (1–5 each)

## Identified Threats & Recommended Countermeasures

| Component | STRIDE Category | Threat | Countermeasures | Likelihood | Impact | Risk Score | Risk Level |
|---|---|---|---|---:|---:|---:|---|
| public_api | Spoofing | An attacker may impersonate a legitimate API user. | Use OAuth2/OIDC authentication.; Use short-lived JWT tokens.; Consider mutual TLS for service-to-service communication. | 3 | 3 | 9 | Medium |
| public_api | Denial of Service | An attacker may overwhelm the public API with requests. | Apply rate limiting.; Use a Web Application Firewall.; Configure API gateway quotas. | 3 | 3 | 9 | Medium |
| database_pii | Information Disclosure | Sensitive personal information may be exposed. | Encrypt sensitive data at rest.; Use TLS for data in transit.; Apply least-privilege database access. | 3 | 3 | 9 | Medium |
| database_pii | Tampering | An attacker may modify stored database records. | Use parameterized SQL queries.; Maintain immutable audit logs.; Monitor database activity. | 3 | 3 | 9 | Medium |
| admin_portal | Elevation of Privilege | An attacker may gain unauthorized administrative privileges. | Require phishing-resistant multi-factor authentication.; Use role-based access control.; Apply just-in-time privileged access. | 3 | 3 | 9 | Medium |
| admin_portal | Repudiation | An administrator may deny performing a sensitive action. | Maintain tamper-evident audit logs.; Record administrator actions.; Forward security logs to a monitoring system. | 3 | 3 | 9 | Medium |

## Assessment Summary

- **Components assessed:** 3
- **Threats identified:** 6

## Important Notes

- This is a rule-based baseline assessment, not an automatic vulnerability scan.
- Risk scores are illustrative initial estimates, not validated risk measurements.
- Review findings and adjust likelihood and impact for the actual application.
- Countermeasures should be validated against the target cloud environment.