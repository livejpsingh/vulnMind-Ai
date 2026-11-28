# Inception Document: VulnMind AI (`vulnmind-001`)

- **Feature ID**: `vulnmind-001`
- **Project**: VulnMind AI — Open-Source AI-Powered Application Security Testing Platform
- **Repository Root**: `c:\workspace\public\AI-Agent\vulnMind-Ai`
- **License**: Apache-2.0
- **Status**: `APPROVED` (All questions resolved via architectural blueprint)

## 1. Objective & Scope
Build an extensible, multi-language, multi-agent security analysis platform that accepts a software repository (GitHub, GitLab, Local Git, ZIP) and answers six core questions:
1. What programming languages, frameworks, and dependencies does this application use?
2. Which files, functions, APIs, and backend components are potentially vulnerable?
3. Can untrusted input reach a sensitive operation?
4. Can multiple weaknesses combine into a meaningful attack path?
5. Can the finding be independently verified without attacking a production system?
6. How can the vulnerability be fixed, and can the fix be tested?

## 2. Architectural Principles
- **Plugin-first**: Every scanner (`Semgrep`, `CodeQL`, `Joern`, `Trivy`, `OSV-Scanner`, `Gitleaks`) implements `ScannerAdapter`.
- **Language-agnostic core**: Orchestration, normalization, correlation, and deterministic risk scoring do not depend on a single language.
- **Evidence-first AI**: AI findings must include verifiable source-code evidence (`file_path`, `start_line`, `end_line`, snippet/graph).
- **Human approval**: Potentially disruptive testing and code changes require explicit human approval (`Passive`, `Assisted`, `ControlledAutonomous` modes).
- **Reproducibility**: Every scan records tool versions, rulesets, model versions, and analysis configuration.
- **Security isolation**: Treat all scanned repositories as untrusted input; never execute untrusted build scripts by default, redact secrets before LLM context, and deny outbound network access in worker sandboxes.

## 3. Unresolved Questions
- `Q1` (Target Folder): Existing `vulnMind-Ai` directory vs `vulnMin-Ai` typo in prompt -> **RESOLVED**: Use `c:\workspace\public\AI-Agent\vulnMind-Ai`.
- `Q2` (MVP Languages): Phase 1 deep support -> **RESOLVED**: Python, Java, JavaScript/TypeScript, PHP (with broad language detection for Go, C/C++, C#, Ruby, Rust).
- `Q3` (Runtime Dependencies): Ensure core orchestration, scanners, validators, reporting, and tests run cleanly in Python 3.11+ without requiring live external Docker/LLM services during unit/integration testing, while supporting FastAPI, LangGraph, LiteLLM, PostgreSQL/pgvector in production -> **APPROVED_ASSUMPTION**.
