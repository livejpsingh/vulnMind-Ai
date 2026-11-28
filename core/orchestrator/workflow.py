"""End-to-end controlled state-machine orchestrator for VulnMind AI."""

from __future__ import annotations

from pathlib import Path
from uuid import uuid4

from agents.attack_path.agent import AttackPathAgent
from agents.code_auditor.agent import CodeAuditorAgent
from agents.dependency_intelligence.agent import DependencyIntelligenceAgent
from agents.language_intelligence.agent import LanguageIntelligenceAgent
from agents.reconnaissance.agent import ReconnaissanceAgent
from agents.remediation.agent import RemediationAgent
from agents.reporting.agent import ReportingAgent
from agents.taint_analysis.agent import TaintAnalysisAgent
from agents.verification.agent import VerificationAgent
from core.findings.normalizer import FindingNormalizer
from core.findings.risk_scoring import calculate_risk_score
from core.orchestrator.approvals import ApprovalGate
from core.orchestrator.state import WorkflowState
from core.repository.git_ingestion import RepositoryIngestor
from database.models.schema import OperatingMode, ScanContext, ScanJobRecord
from database.repositories.finding_repo import FindingRepository
from scanners.base import ScannerAdapter, ScannerManager
from scanners.codeql.adapter import CodeQLAdapter
from scanners.joern.adapter import JoernAdapter
from scanners.osv.adapter import OSVAdapter
from scanners.secrets.adapter import SecretsAdapter
from scanners.semgrep.adapter import SemgrepAdapter
from scanners.trivy.adapter import TrivyAdapter


def default_scanners() -> list[ScannerAdapter]:
    return [
        SemgrepAdapter(),
        CodeQLAdapter(),
        JoernAdapter(),
        TrivyAdapter(),
        OSVAdapter(),
        SecretsAdapter(),
    ]


class VulnMindOrchestrator:
    """Executes the controlled 8-agent + multi-scanner security analysis pipeline."""

    def __init__(
        self,
        scanners: list[ScannerAdapter] | None = None,
        repository: FindingRepository | None = None,
        approval_gate: ApprovalGate | None = None,
    ) -> None:
        self.scanners = scanners or default_scanners()
        self.repository = repository or FindingRepository()
        self.approval_gate = approval_gate or ApprovalGate()

    async def run_scan(
        self,
        source: str,
        mode: OperatingMode = OperatingMode.PASSIVE,
        authorized_scope: list[str] | None = None,
    ) -> ScanJobRecord:
        ingested = RepositoryIngestor().ingest(source)
        scan_id = str(uuid4())
        try:
            state = WorkflowState(
                scan_id=scan_id,
                repository_path=str(ingested.local_path),
                mode=mode,
                authorized_scope=authorized_scope or [],
            )

            # 1. Reconnaissance & Language Intelligence
            state = ReconnaissanceAgent().run(state)
            state = LanguageIntelligenceAgent().run(state)

            # 2. Run Traditional Scanners (fail-closed)
            context = ScanContext(
                repository_path=str(ingested.local_path),
                scan_id=scan_id,
                languages=list(state.languages.keys()),
                authorized_scope=state.authorized_scope,
                mode=mode,
            )
            raw_findings, records = await ScannerManager(self.scanners).run_all(context)
            state.scanner_records = records
            state.findings = FindingNormalizer().normalize(raw_findings)

            # 3. AI Investigation, Taint, Dependency, Attack Path, Verification, Remediation
            state = CodeAuditorAgent().run(state)
            state = TaintAnalysisAgent().run(state)
            state = DependencyIntelligenceAgent().run(state)
            state = AttackPathAgent().run(state)
            state = VerificationAgent().run(state)
            state = RemediationAgent().run(state)
            state = ReportingAgent().run(state)

            # 4. Deterministic Risk Scoring
            for finding in state.findings:
                finding.risk_score = calculate_risk_score(finding)
            state.findings.sort(key=lambda f: f.risk_score, reverse=True)
            state.status = "completed"

            record = ScanJobRecord(
                scan_id=scan_id,
                repository_path=str(Path(source)),
                mode=mode.value,
                status=state.status,
                languages=list(state.languages.keys()),
                frameworks=state.frameworks,
                tool_versions={r.scanner_name: r.scanner_version for r in records},
                model_versions={"orchestrator": "deterministic+langgraph-ready-0.1"},
                findings=state.findings,
                attack_paths=state.attack_paths,
                scanner_records=records,
                remediations=state.remediations,
            )
            self.repository.save_scan(record)
            return record
        finally:
            ingested.cleanup()

    def run_scan_sync(
        self,
        source: str,
        mode: OperatingMode = OperatingMode.PASSIVE,
        authorized_scope: list[str] | None = None,
    ) -> ScanJobRecord:
        coro = self.run_scan(source=source, mode=mode, authorized_scope=authorized_scope)
        try:
            while True:
                coro.send(None)
        except StopIteration as stop:
            return stop.value
