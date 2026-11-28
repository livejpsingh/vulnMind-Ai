# Security Policy

## Reporting a Vulnerability
Please report security vulnerabilities responsibly by emailing `security@vulnmind.example` or opening a private security advisory. Do not disclose unpatched vulnerabilities publicly.

## Threat Model & Isolation Guarantees
- Scanned repositories are treated as **untrusted input** (including potential prompt injection in comments/strings and malicious build scripts).
- Build script execution is **disabled by default**.
- Outbound network access from scanner worker containers is **denied by default**.
- Secrets are redacted prior to LLM context construction.
- Potentially disruptive verification or automated patching requires explicit human approval (`Assisted` or `ControlledAutonomous` mode with authorized scope).
