"""Agent 1 — Repository Reconnaissance."""

from __future__ import annotations

from pathlib import Path

from core.orchestrator.state import WorkflowState
from core.repository.file_indexer import FileIndexer
from core.repository.framework_detector import FrameworkDetector
from core.repository.language_detector import LanguageDetector


class ReconnaissanceAgent:
    name = "reconnaissance_agent"

    def run(self, state: WorkflowState) -> WorkflowState:
        repo_root = Path(state.repository_path)
        files = FileIndexer().index(repo_root)
        state.languages = LanguageDetector().detect(files)
        stack = FrameworkDetector().detect(files)
        state.frameworks = stack.frameworks
        state.apis = stack.apis
        state.databases = stack.databases
        state.infrastructure = stack.infrastructure
        state.build_manifests = stack.build_manifests
        state.agent_history.append(
            {
                "agent": self.name,
                "indexed_files": len(files),
                "languages": list(state.languages.keys()),
                "frameworks": state.frameworks,
            }
        )
        return state
