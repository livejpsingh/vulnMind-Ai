"""CodeQL semantic data-flow scanner adapter."""

from __future__ import annotations

from pathlib import Path

from core.analysis.dataflow import DataflowAnalyzer
from core.intelligence.cwe_mapping import map_cwe_to_owasp
from core.repository.file_indexer import FileIndexer
from database.models.schema import Finding, ScanContext
from scanners.base import ScannerAdapter


class CodeQLAdapter(ScannerAdapter):
    """Adapter for CodeQL query packs with Python AST dataflow fallback."""

    def scanner_name(self) -> str:
        return "codeql"

    async def scan(self, context: ScanContext) -> list[Finding]:
        repo_root = Path(context.repository_path)
        analyzer = DataflowAnalyzer()
        findings: list[Finding] = []

        for item in FileIndexer().index(repo_root):
            if item.extension != ".py":
                continue
            for edge in analyzer.trace_python_file(item.absolute_path, item.relative_path):
                if edge.sanitized:
                    continue
                cwe_ids = [edge.cwe_id]
                findings.append(
                    Finding(
                        title=f"Semantic data-flow from {edge.source_var} to {edge.sink_call}",
                        rule_id=f"codeql.dataflow.{edge.cwe_id.lower()}",
                        severity="high",
                        confidence="high",
                        file_path=edge.file_path,
                        start_line=edge.sink_line,
                        end_line=edge.sink_line,
                        cwe_ids=cwe_ids,
                        owasp_categories=map_cwe_to_owasp(cwe_ids),
                        description=(
                            f"Untrusted parameter/variable '{edge.source_var}' (line {edge.source_line}) "
                            f"reaches sink '{edge.sink_call}' (line {edge.sink_line}) in {edge.function_name}()."
                        ),
                        evidence={
                            "source_var": edge.source_var,
                            "source_line": edge.source_line,
                            "sink_call": edge.sink_call,
                            "sink_line": edge.sink_line,
                            "function": edge.function_name,
                        },
                        scanner=self.scanner_name(),
                    )
                )
        return findings
