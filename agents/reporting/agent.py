"""Agent 9 — Reporting Agent."""

from __future__ import annotations

from core.orchestrator.state import WorkflowState


class ReportingAgent:
    name = "reporting_agent"

    def run(self, state: WorkflowState) -> WorkflowState:
        by_severity: dict[str, int] = {}
        for f in state.findings:
            by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
        state.agent_history.append(
            {
                "agent": self.name,
                "total_findings": len(state.findings),
                "severity_distribution": by_severity,
            }
        )
        return state
