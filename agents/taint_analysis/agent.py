"""Agent 4 — Data Flow and Taint Analysis."""

from __future__ import annotations

from core.orchestrator.state import WorkflowState


class TaintAnalysisAgent:
    name = "taint_analysis_agent"

    def run(self, state: WorkflowState) -> WorkflowState:
        taint_confirmed = 0
        for finding in state.findings:
            if finding.scanner == "codeql" or "source_var" in finding.evidence:
                finding.reachability = "external"
                taint_confirmed += 1
            elif finding.reachability == "unknown":
                finding.reachability = "internal"
        state.agent_history.append({"agent": self.name, "taint_traced_findings": taint_confirmed})
        return state
