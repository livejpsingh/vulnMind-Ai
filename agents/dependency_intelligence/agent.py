"""Agent 5 — Dependency Intelligence."""

from __future__ import annotations

from core.orchestrator.state import WorkflowState


class DependencyIntelligenceAgent:
    name = "dependency_intelligence_agent"

    def run(self, state: WorkflowState) -> WorkflowState:
        dep_findings = [f for f in state.findings if f.scanner == "osv"]
        state.agent_history.append(
            {
                "agent": self.name,
                "manifests": state.build_manifests,
                "vulnerable_dependencies": len(dep_findings),
            }
        )
        return state
