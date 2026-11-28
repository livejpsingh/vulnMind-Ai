"""Repository persistence abstraction (in-memory store with PostgreSQL SQL schema parity)."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from database.models.schema import Finding, FindingStatus, ScanJobRecord


class FindingRepository:
    """Stores scan jobs, findings, and audit events."""

    def __init__(self) -> None:
        self._scans: dict[str, ScanJobRecord] = {}
        self._audit_logs: list[dict[str, Any]] = []

    def save_scan(self, scan: ScanJobRecord) -> None:
        self._scans[scan.scan_id] = scan
        self.record_audit("system", "scan_saved", "scan_job", scan.scan_id, {"mode": scan.mode})

    def get_scan(self, scan_id: str) -> ScanJobRecord | None:
        return self._scans.get(scan_id)

    def list_scans(self) -> list[ScanJobRecord]:
        return list(self._scans.values())

    def update_finding_status(self, scan_id: str, finding_id: str, status: FindingStatus) -> Finding:
        scan = self._scans.get(scan_id)
        if scan is None:
            raise KeyError(f"Unknown scan_id: {scan_id}")
        for finding in scan.findings:
            if finding.id == finding_id:
                finding.transition_to(status)
                self.record_audit(
                    "analyst",
                    "finding_status_updated",
                    "finding",
                    finding_id,
                    {"status": status.value},
                )
                return finding
        raise KeyError(f"Unknown finding_id: {finding_id}")

    def record_audit(
        self,
        actor: str,
        action: str,
        resource_type: str,
        resource_id: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        self._audit_logs.append(
            {
                "actor": actor,
                "action": action,
                "resource_type": resource_type,
                "resource_id": resource_id,
                "metadata": metadata or {},
            }
        )

    def list_audit_logs(self) -> list[dict[str, Any]]:
        return list(self._audit_logs)

    def export_summary(self) -> dict[str, Any]:
        return {
            "total_scans": len(self._scans),
            "scans": [asdict(s) for s in self._scans.values()],
        }
