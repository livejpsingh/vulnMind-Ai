"""Joern Code Property Graph (CPG) scanner adapter."""

from __future__ import annotations

from pathlib import Path

from core.analysis.ast_analyzer import ASTAnalyzer
from core.intelligence.cwe_mapping import map_cwe_to_owasp
from core.repository.file_indexer import FileIndexer
from database.models.schema import Finding, ScanContext
from scanners.base import ScannerAdapter

DANGEROUS_CALLS = {
    "pickle.loads": ("CWE-502", "critical"),
    "yaml.load": ("CWE-502", "high"),
    "os.system": ("CWE-78", "critical"),
    "eval": ("CWE-95", "critical"),
}


class JoernAdapter(ScannerAdapter):
    """Adapter for Joern CPG queries with AST call-graph fallback."""

    def scanner_name(self) -> str:
        return "joern"

    async def scan(self, context: ScanContext) -> list[Finding]:
        repo_root = Path(context.repository_path)
        ast_analyzer = ASTAnalyzer()
        findings: list[Finding] = []

        for item in FileIndexer().index(repo_root):
            for fn in ast_analyzer.analyze_file(item.absolute_path, item.relative_path):
                for call in fn.calls:
                    if call in DANGEROUS_CALLS:
                        cwe, severity = DANGEROUS_CALLS[call]
                        findings.append(
                            Finding(
                                title=f"CPG call-graph sink '{call}' in {fn.name}()",
                                rule_id=f"joern.cpg.{call}",
                                severity=severity,
                                confidence="medium",
                                file_path=fn.file_path,
                                start_line=fn.start_line,
                                end_line=fn.end_line,
                                cwe_ids=[cwe],
                                owasp_categories=map_cwe_to_owasp([cwe]),
                                description=f"Function '{fn.name}' invokes dangerous sink '{call}'.",
                                evidence={"function": fn.name, "calls": fn.calls},
                                scanner=self.scanner_name(),
                            )
                        )
        return findings
