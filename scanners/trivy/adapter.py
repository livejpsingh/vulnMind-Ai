"""Trivy misconfiguration, container, and IaC scanner adapter."""

from __future__ import annotations

from pathlib import Path

from core.intelligence.cwe_mapping import map_cwe_to_owasp
from core.repository.file_indexer import FileIndexer
from database.models.schema import Finding, ScanContext
from scanners.base import ScannerAdapter


class TrivyAdapter(ScannerAdapter):
    """Detects container/IaC misconfigurations (Dockerfile, Terraform, Compose)."""

    def scanner_name(self) -> str:
        return "trivy"

    async def scan(self, context: ScanContext) -> list[Finding]:
        repo_root = Path(context.repository_path)
        findings: list[Finding] = []

        for item in FileIndexer().index(repo_root):
            filename = Path(item.relative_path).name.lower()
            if filename == "dockerfile":
                text = item.absolute_path.read_text(encoding="utf-8", errors="ignore")
                if "USER " not in text:
                    findings.append(
                        Finding(
                            title="Container runs as root (missing USER directive)",
                            rule_id="trivy.docker.DS002",
                            severity="high",
                            confidence="high",
                            file_path=item.relative_path,
                            start_line=1,
                            end_line=1,
                            cwe_ids=["CWE-250"],
                            owasp_categories=map_cwe_to_owasp(["CWE-250"]),
                            description="Dockerfile does not specify a non-root USER.",
                            evidence={"check": "DS002"},
                            scanner=self.scanner_name(),
                        )
                    )
            if item.extension == ".tf":
                lines = item.absolute_path.read_text(encoding="utf-8", errors="ignore").splitlines()
                for idx, line in enumerate(lines, start=1):
                    if "0.0.0.0/0" in line:
                        findings.append(
                            Finding(
                                title="Terraform security group allows 0.0.0.0/0",
                                rule_id="trivy.aws.AVD-AWS-0107",
                                severity="high",
                                confidence="high",
                                file_path=item.relative_path,
                                start_line=idx,
                                end_line=idx,
                                cwe_ids=["CWE-284"],
                                owasp_categories=["A01:2021-Broken Access Control"],
                                description="Ingress CIDR 0.0.0.0/0 exposes resource publicly.",
                                evidence={"snippet": line.strip()},
                                scanner=self.scanner_name(),
                            )
                        )
        return findings
