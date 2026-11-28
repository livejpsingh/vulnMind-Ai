# VulnMind AI

**Open-source AI-powered application security testing (AI-SAST + SCA + autonomous code auditing).**

VulnMind AI combines mature static analysis, software composition analysis, secret detection, and code-graph tooling as the **evidence engine** with specialized LangGraph-orchestrated AI agents as the **reasoning and investigation engine**.

## Core Capabilities

1. **Repository Intelligence**: Detects programming languages (Python, Java, JS/TS, PHP, Go, C/C++, C#, Ruby, Rust), frameworks, APIs, and dependency manifests.
2. **Multi-Scanner Evidence Engine**: Unified `ScannerAdapter` contract for Semgrep, CodeQL, Joern, Trivy, OSV-Scanner, and Gitleaks.
3. **8 Specialized Security Agents**: Recon, Language Intelligence, Code Auditor, Taint Analysis, Dependency Intelligence, Attack Path Research, Independent Verification, and Remediation.
4. **Deterministic Risk Scoring & Lifecycle**: Separates severity from confidence; never lets an LLM invent severity scores.
5. **Security-First Isolation**: Treats all scanned repositories as untrusted input, redacts secrets before LLM context, disables build scripts by default, and enforces human approval gates.
6. **Standardized Reporting**: Exports SARIF 2.1.0, JSON, HTML, and PDF-ready reports.

## Quick Start

```bash
# Run unit & integration tests
python -m pytest

# Run linter
python -m ruff check .

# Run a local scan via CLI
python -m core.cli scan ./tests/benchmark/sample_vuln_app --mode passive --format sarif
```

## Architecture

See [docs/architecture.md](docs/architecture.md), [docs/agents.md](docs/agents.md), [docs/scanner-integration.md](docs/scanner-integration.md), and [docs/threat-model.md](docs/threat-model.md).
