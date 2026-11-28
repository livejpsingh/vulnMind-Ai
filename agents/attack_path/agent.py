"""Agent 6 — Attack Path Research."""

from __future__ import annotations

from core.findings.correlator import FindingCorrelator
from core.orchestrator.state import WorkflowState


class AttackPathAgent:
    name = "attack_path_agent"

    def run(self, state: WorkflowState) -> WorkflowState:
        findings, paths = FindingCorrelator().correlate(state.findings)
        state.findings = findings
        state.attack_paths = paths
        state.agent_history.append({"agent": self.name, "attack_paths_hypothesized": len(paths)})
        return state
