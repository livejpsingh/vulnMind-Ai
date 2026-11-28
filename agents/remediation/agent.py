"""Agent 8 — Remediation Agent."""

from __future__ import annotations

from core.orchestrator.state import WorkflowState
from database.models.schema import FindingStatus, OperatingMode
from remediation.patch_generator import PatchGenerator


class RemediationAgent:
    name = "remediation_agent"

    def run(self, state: WorkflowState) -> WorkflowState:
        if state.mode == OperatingMode.PASSIVE:
            state.agent_history.append({"agent": self.name, "patches_generated": 0, "skipped_reason": "passive_mode"})
            return state

        generator = PatchGenerator()
        for finding in state.findings:
            if finding.status in {FindingStatus.EVIDENCE_SUPPORTED.value, FindingStatus.VERIFIED.value}:
                patch = generator.generate(finding)
                if patch:
                    state.remediations.append(patch)
                    finding.transition_to(FindingStatus.REMEDIATION_PROPOSED)
        state.agent_history.append({"agent": self.name, "patches_generated": len(state.remediations)})
        return state
