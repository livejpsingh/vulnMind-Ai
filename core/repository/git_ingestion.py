"""Repository ingestion for Local Git, GitHub/GitLab URLs, and ZIP archives with safety guards."""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse


@dataclass
class IngestedRepository:
    source_type: str
    source_uri: str
    local_path: Path
    is_temporary: bool = False

    def cleanup(self) -> None:
        if self.is_temporary and self.local_path.exists():
            shutil.rmtree(self.local_path, ignore_errors=True)


class RepositoryIngestor:
    """Safely ingests repositories into an isolated workspace without executing build scripts."""

    ALLOWED_GIT_SCHEMES = {"https", "ssh"}

    def ingest(self, source: str, destination: Path | None = None) -> IngestedRepository:
        candidate = Path(source)
        if candidate.exists() and candidate.is_dir():
            return IngestedRepository(
                source_type="local_git" if (candidate / ".git").exists() else "local_dir",
                source_uri=str(candidate.resolve()),
                local_path=candidate.resolve(),
                is_temporary=False,
            )

        if candidate.exists() and candidate.is_file() and candidate.suffix.lower() == ".zip":
            return self._extract_zip(candidate, destination)

        parsed = urlparse(source)
        if parsed.scheme in self.ALLOWED_GIT_SCHEMES and parsed.netloc:
            return self._clone_git(source, parsed.netloc, destination)

        raise ValueError(f"Unsupported or invalid repository source: {source}")

    def _extract_zip(self, zip_path: Path, destination: Path | None) -> IngestedRepository:
        target_dir = destination or Path(tempfile.mkdtemp(prefix="vulnmind_zip_"))
        target_dir.mkdir(parents=True, exist_ok=True)
        resolved_target = target_dir.resolve()
        with zipfile.ZipFile(zip_path, "r") as zf:
            for member in zf.infolist():
                member_path = (resolved_target / member.filename).resolve()
                if not str(member_path).startswith(str(resolved_target)):
                    raise ValueError(f"Zip slip path traversal blocked: {member.filename}")
            zf.extractall(resolved_target)
        return IngestedRepository(
            source_type="zip",
            source_uri=str(zip_path.resolve()),
            local_path=resolved_target,
            is_temporary=destination is None,
        )

    def _clone_git(self, url: str, host: str, destination: Path | None) -> IngestedRepository:
        target_dir = destination or Path(tempfile.mkdtemp(prefix="vulnmind_git_"))
        source_type = "gitlab" if "gitlab" in host.lower() else "github"
        subprocess.run(
            ["git", "clone", "--depth", "1", "--config", "core.symlinks=false", url, str(target_dir)],
            check=True,
            capture_output=True,
            text=True,
        )
        return IngestedRepository(
            source_type=source_type,
            source_uri=url,
            local_path=target_dir.resolve(),
            is_temporary=destination is None,
        )
