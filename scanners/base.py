"""Standard ScannerAdapter interface and fail-closed ScannerManager."""

from __future__ import annotations

import time
from abc import ABC, abstractmethod

from database.models.schema import Finding, ScanContext, ScannerExecutionRecord


class ScannerAdapter(ABC):
    """Base contract for all security scanner integrations."""

    @abstractmethod
    async def scan(self, context: ScanContext) -> list[Finding]:
        """Execute scan and return normalized candidate findings."""

    @abstractmethod
    def scanner_name(self) -> str:
        """Return canonical scanner identifier."""

    def scanner_version(self) -> str:
        return "builtin-0.1.0"

    def ruleset_version(self) -> str:
        return "vulnmind-default-0.1"


class ScannerManager:
    """Runs registered scanner adapters and records verifiable execution telemetry."""

    def __init__(self, adapters: list[ScannerAdapter]) -> None:
        self.adapters = adapters

    async def run_all(self, context: ScanContext) -> tuple[list[Finding], list[ScannerExecutionRecord]]:
        all_findings: list[Finding] = []
        records: list[ScannerExecutionRecord] = []

        for adapter in self.adapters:
            start = time.perf_counter()
            try:
                findings = await adapter.scan(context)
                elapsed_ms = int((time.perf_counter() - start) * 1000)
                all_findings.extend(findings)
                records.append(
                    ScannerExecutionRecord(
                        scanner_name=adapter.scanner_name(),
                        scanner_version=adapter.scanner_version(),
                        ruleset_version=adapter.ruleset_version(),
                        exit_code=0,
                        success=True,
                        execution_ms=elapsed_ms,
                        findings_count=len(findings),
                    )
                )
            except Exception as exc:
                elapsed_ms = int((time.perf_counter() - start) * 1000)
                # Fail-closed: never treat a failed scanner execution as a clean scan.
                records.append(
                    ScannerExecutionRecord(
                        scanner_name=adapter.scanner_name(),
                        scanner_version=adapter.scanner_version(),
                        ruleset_version=adapter.ruleset_version(),
                        exit_code=1,
                        success=False,
                        execution_ms=elapsed_ms,
                        findings_count=0,
                        error_message=str(exc),
                    )
                )
        return all_findings, records
