# VulnMind AI

**Open-source AI-powered application security testing platform (AI-SAST + SCA + autonomous code auditing).**

VulnMind AI combines mature security tools (Semgrep, CodeQL, Joern, Trivy, OSV-Scanner, Gitleaks) as the **evidence engine** with LangGraph-ready multi-agent orchestration as the **reasoning and investigation engine**.

---

## Objective

VulnMind AI accepts an existing software repository (GitHub, GitLab, local Git, or ZIP archive) and answers six core security questions:

1. **Stack & Dependencies**: What programming languages, frameworks, and dependencies does this application use?
2. **Attack Surface**: Which files, functions, APIs, and backend components are potentially vulnerable?
3. **Data Flow & Taint**: Can untrusted input reach a sensitive operation?
4. **Attack Paths**: Can multiple weaknesses combine into a meaningful attack path?
5. **Independent Verification**: Can the finding be independently verified without attacking a production system?
6. **Remediation**: How can the vulnerability be fixed, and can the fix be tested?

### Architectural Principles
- **Plugin-first**: Every scanner implements `ScannerAdapter` and is replaceable.
- **Evidence-first AI**: Findings require verifiable source-code evidence (`file_path`, line numbers, snippets/graphs).
- **Deterministic Risk Scoring**: Severity and confidence are separated; LLMs never invent severity scores.
- **Security Isolation**: Scanned repositories are treated as untrusted input; build scripts are disabled by default, secrets are redacted before LLM context, and human approval is required for disruptive verification or patch application.

---

## How to Run

### 1. Run via CLI (No external dependencies required)
```powershell
cd c:\workspace\public\AI-Agent\vulnMind-Ai

# Scan a repository and output JSON
python -m core.cli scan ./tests/benchmark/sample_vuln_app --mode passive --format json

# Export a SARIF 2.1.0 report
python -m core.cli scan ./tests/benchmark/sample_vuln_app --mode passive --format sarif --output report.sarif.json

# Export an HTML report (with remediation suggestions in assisted mode)
python -m core.cli scan ./tests/benchmark/sample_vuln_app --mode assisted --format html --output report.html
```

### 2. Run Tests & Linter
```powershell
python -m ruff check .
python -m pytest -v
```

### 3. Run the FastAPI Backend API
```powershell
pip install -e ".[full]"
uvicorn apps.api.main:app --reload --port 8000
```
- Health check: `GET http://localhost:8000/health`
- Interactive Swagger docs: `http://localhost:8000/docs`

### 4. Run the Next.js Security Dashboard
```powershell
cd apps/web
npm install
npm run dev
```
- Dashboard URL: `http://localhost:3000`

### 5. Run Full Stack with Docker Compose
Includes PostgreSQL (`pgvector`), Redis, FastAPI API, and isolated worker containers (`network_mode: none`, `read_only: true`, `cap_drop: ALL`):
```powershell
docker compose up -d
```

---

## How to Use

### Operating Modes
| Mode | Capabilities |
|---|---|
| `passive` | Source analysis, dependency/secret scanning, evidence verification, and reporting (default). |
| `assisted` | Adds AI investigation and proposed remediation patches requiring human review. |
| `controlled_autonomous` | Allows bounded verification only against explicitly declared `authorized_scope` targets. |

### CLI Options
```text
python -m core.cli scan <target> [--mode passive|assisted|controlled_autonomous] [--format json|sarif|html] [--output <file>]
```

### REST API Usage
- `POST /api/v1/scans` — Submit `{ "source": "<path_or_url>", "mode": "passive", "authorized_scope": [] }`
- `GET /api/v1/scans/{scan_id}` — Retrieve scan status, languages, findings, attack paths, and remediations
- `GET /api/v1/scans/{scan_id}/sarif` — Export SARIF 2.1.0 JSON

### Extending with Custom Scanners or Agents
- **Custom Scanner**: Subclass `ScannerAdapter` in `scanners/base.py` and register it in `default_scanners()` (`core/orchestrator/workflow.py`).
- **Custom Agent**: Add an agent with `run(state: WorkflowState) -> WorkflowState` under `agents/` and invoke it in `VulnMindOrchestrator.run_scan()`.

---

## Support & Documentation

- **Architecture**: [docs/architecture.md](docs/architecture.md)
- **Agents Design**: [docs/agents.md](docs/agents.md)
- **Scanner Integration**: [docs/scanner-integration.md](docs/scanner-integration.md)
- **API Reference**: [docs/api.md](docs/api.md)
- **Threat Model & Isolation**: [docs/threat-model.md](docs/threat-model.md)
- **Roadmap**: [docs/roadmap.md](docs/roadmap.md)
- **Security Policy**: [SECURITY.md](SECURITY.md) — Please report security vulnerabilities privately via `security@vulnmind.example`.
- **Contributing**: [CONTRIBUTING.md](CONTRIBUTING.md) & [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
- **License**: Apache License 2.0 ([LICENSE](LICENSE))
