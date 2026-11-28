"""Agent 3 — AI Code Auditor (evidence-backed review of candidate findings)."""

from __future__ import annotations

from core.orchestrator.state import WorkflowState
from database.models.schema import FindingStatus


class CodeAuditorAgent:
    name = "code_auditor_agent"

    def run(self, state: WorkflowState) -> WorkflowState:
        reviewed = 0
        for finding in state.findings:
            if finding.status == FindingStatus.CANDIDATE.value:
                finding.transition_to(FindingStatus.UNDER_INVESTIGATION)
                if finding.evidence:
                    finding.transition_to(FindingStatus.EVIDENCE_SUPPORTED)
                reviewed += 1
        state.agent_history.append({"agent": self.name, "findings_reviewed": reviewed})
        return state
