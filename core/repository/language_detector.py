"""Multi-language detection across MVP and Phase 2 ecosystems."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from core.repository.file_indexer import IndexedFile

EXTENSION_LANGUAGE_MAP: dict[str, str] = {
    ".py": "python",
    ".java": "java",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".php": "php",
    ".go": "go",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".hpp": "cpp",
    ".cs": "csharp",
    ".rb": "ruby",
    ".rs": "rust",
}

PHASE1_DEEP_LANGUAGES = {"python", "java", "javascript", "typescript", "php"}


class LanguageDetector:
    """Detects programming languages and counts files per ecosystem."""

    def detect(self, files: list[IndexedFile]) -> dict[str, int]:
        counts: Counter[str] = Counter()
        for item in files:
            lang = EXTENSION_LANGUAGE_MAP.get(item.extension)
            if lang:
                counts[lang] += 1
        return dict(counts)

    def is_deep_supported(self, language: str) -> bool:
        return language.lower() in PHASE1_DEEP_LANGUAGES

    def detect_from_path(self, repo_root: Path) -> dict[str, int]:
        from core.repository.file_indexer import FileIndexer

        return self.detect(FileIndexer().index(repo_root))
