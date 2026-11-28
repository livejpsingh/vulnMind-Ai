"""Agent 7 — Independent Verification (separate from finding-generating agents)."""

from __future__ import annotations

from pathlib import Path

from core.orchestrator.state import WorkflowState
from validators.evidence_validation import EvidenceValidator


class VerificationAgent:
    name = "verification_agent"

    def run(self, state: WorkflowState) -> WorkflowState:
        validator = EvidenceValidator(Path(state.repository_path))
        verified_count = 0
        rejected_count = 0
        for finding in state.findings:
            if validator.verify(finding):
                verified_count += 1
            else:
                rejected_count += 1
        state.agent_history.append(
            {
                "agent": self.name,
                "verified_or_supported": verified_count,
                "rejected_or_needs_review": rejected_count,
            }
        )
        return state
