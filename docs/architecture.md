# VulnMind AI Architecture

VulnMind AI separates four core responsibilities:
1. `core/` — Repository ingestion, language/framework detection, finding normalization, correlation, deterministic risk scoring, and LangGraph-compatible workflow orchestration.
2. `scanners/` — Pluggable `ScannerAdapter` integrations for Semgrep, CodeQL, Joern, Trivy, OSV-Scanner, and Gitleaks.
3. `agents/` — Eight specialized autonomous security agents with strict permission boundaries.
4. `validators/` & `remediation/` — Independent evidence verification, isolated validation, minimal patch generation, and regression checking.

## Deterministic Risk Scoring
Severity and confidence are tracked independently. LLMs are never allowed to invent severity scores; scoring combines CVSS/CWE base weights, reachability, authentication/privilege requirements, and verification status.
