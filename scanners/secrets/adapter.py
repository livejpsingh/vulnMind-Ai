"""Gitleaks-compatible hardcoded secret and credential detection adapter."""

from __future__ import annotations

import re
from pathlib import Path

from core.intelligence.cwe_mapping import map_cwe_to_owasp
from core.repository.file_indexer import FileIndexer
from database.models.schema import Finding, ScanContext
from scanners.base import ScannerAdapter

SECRET_RULES: list[tuple[str, str, re.Pattern[str]]] = [
    ("secrets.aws-access-key", "Hardcoded AWS Access Key ID", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("secrets.github-pat", "Hardcoded GitHub Personal Access Token", re.compile(r"ghp_[A-Za-z0-9]{20,}")),
    (
        "secrets.private-key",
        "Hardcoded Private Key Header",
        re.compile(r"-----BEGIN (RSA|EC|OPENSSH) PRIVATE KEY-----"),
    ),
    (
        "secrets.generic-password",
        "Hardcoded password or API secret literal",
        re.compile(r"(?i)(password|api_secret|secret_key)\s*=\s*['\"][^'\"]{8,}['\"]"),
    ),
]


class SecretsAdapter(ScannerAdapter):
    """Detects exposed credentials without leaking raw secrets into finding descriptions."""

    def scanner_name(self) -> str:
        return "secrets"

    async def scan(self, context: ScanContext) -> list[Finding]:
        repo_root = Path(context.repository_path)
        findings: list[Finding] = []
        for item in FileIndexer().index(repo_root):
            try:
                lines = item.absolute_path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue
            for idx, line in enumerate(lines, start=1):
                for rule_id, title, pattern in SECRET_RULES:
                    if pattern.search(line):
                        findings.append(
                            Finding(
                                title=title,
                                rule_id=rule_id,
                                severity="high",
                                confidence="high",
                                file_path=item.relative_path,
                                start_line=idx,
                                end_line=idx,
                                cwe_ids=["CWE-798"],
                                owasp_categories=map_cwe_to_owasp(["CWE-798"]),
                                description=f"{title} detected (value redacted for safety).",
                                evidence={"redacted": True, "rule": rule_id},
                                scanner=self.scanner_name(),
                            )
                        )
        return findings
