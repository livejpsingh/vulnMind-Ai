"""Agent 2 — Language Intelligence."""

from __future__ import annotations

from core.orchestrator.state import WorkflowState
from languages.profiles import get_language_profile


class LanguageIntelligenceAgent:
    name = "language_intelligence_agent"

    def run(self, state: WorkflowState) -> WorkflowState:
        selected_scanners: set[str] = set()
        deep_languages: list[str] = []
        for lang in state.languages:
            profile = get_language_profile(lang)
            if profile:
                selected_scanners.update(profile.recommended_scanners)
                if profile.phase == 1:
                    deep_languages.append(lang)
        state.agent_history.append(
            {
                "agent": self.name,
                "deep_languages": deep_languages,
                "recommended_scanners": sorted(selected_scanners),
            }
        )
        return state
