"""Static and regression validators."""

from __future__ import annotations

from pathlib import Path


def validate_file_reference(repo_root: Path, relative_path: str, line: int) -> bool:
    target = (repo_root / relative_path).resolve()
    if not str(target).startswith(str(repo_root.resolve())) or not target.is_file():
        return False
    lines = target.read_text(encoding="utf-8", errors="ignore").splitlines()
    return 1 <= line <= len(lines)
