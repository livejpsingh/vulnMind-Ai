"""Safe file indexing with secret redaction and untrusted-directory exclusions."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

IGNORED_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    "target",
    ".idea",
    ".pytest_cache",
}

SECRET_PATTERNS = [
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"(?i)(api[_-]?key|secret|password|token)\s*[:=]\s*['\"][^'\"]{6,}['\"]"),
    re.compile(r"ghp_[A-Za-z0-9]{20,}"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
]


@dataclass
class IndexedFile:
    relative_path: str
    absolute_path: Path
    extension: str
    size_bytes: int


def redact_secrets(text: str) -> str:
    """Redact potential credentials before passing repository text to LLM prompts."""
    redacted = text
    for pattern in SECRET_PATTERNS:
        redacted = pattern.sub("[REDACTED_SECRET]", redacted)
    return redacted


class FileIndexer:
    """Indexes repository files while skipping ignored directories and oversized binaries."""

    def __init__(self, max_file_bytes: int = 1_000_000) -> None:
        self.max_file_bytes = max_file_bytes

    def index(self, repo_root: Path) -> list[IndexedFile]:
        results: list[IndexedFile] = []
        root = repo_root.resolve()
        for path in sorted(root.rglob("*")):
            if not path.is_file():
                continue
            if any(part in IGNORED_DIRS for part in path.parts):
                continue
            size = path.stat().st_size
            if size > self.max_file_bytes:
                continue
            results.append(
                IndexedFile(
                    relative_path=path.relative_to(root).as_posix(),
                    absolute_path=path,
                    extension=path.suffix.lower(),
                    size_bytes=size,
                )
            )
        return results
