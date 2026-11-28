"""FastAPI-compatible application service and route handlers for VulnMind AI."""

from __future__ import annotations

from dataclasses import asdict
from typing import Any

from core.orchestrator.approvals import ApprovalGate
from core.orchestrator.workflow import VulnMindOrchestrator
from database.models.schema import OperatingMode
from database.repositories.finding_repo import FindingRepository
from reporting.sarif import to_sarif


class VulnMindService:
    """Framework-agnostic API service (wired to FastAPI when installed)."""

    def __init__(self) -> None:
        self.repository = FindingRepository()
        self.approval_gate = ApprovalGate()
        self.orchestrator = VulnMindOrchestrator(
            repository=self.repository,
            approval_gate=self.approval_gate,
        )

    def health(self) -> dict[str, str]:
        return {"status": "ok", "service": "vulnmind-ai", "version": "0.1.0"}

    async def start_scan(
        self,
        source: str,
        mode: str = "passive",
        authorized_scope: list[str] | None = None,
    ) -> dict[str, Any]:
        record = await self.orchestrator.run_scan(
            source=source,
            mode=OperatingMode(mode),
            authorized_scope=authorized_scope or [],
        )
        return asdict(record)

    def get_scan(self, scan_id: str) -> dict[str, Any]:
        record = self.repository.get_scan(scan_id)
        if record is None:
            raise KeyError(f"Scan not found: {scan_id}")
        return asdict(record)

    def get_sarif(self, scan_id: str) -> dict[str, Any]:
        record = self.repository.get_scan(scan_id)
        if record is None:
            raise KeyError(f"Scan not found: {scan_id}")
        return to_sarif(record)


service = VulnMindService()

try:
    from fastapi import FastAPI, HTTPException

    app = FastAPI(title="VulnMind AI API", version="0.1.0")

    @app.get("/health")
    def health() -> dict[str, str]:
        return service.health()

    @app.post("/api/v1/scans")
    async def create_scan(payload: dict[str, Any]) -> dict[str, Any]:
        source = payload.get("source")
        if not source:
            raise HTTPException(status_code=400, detail="Missing 'source'")
        return await service.start_scan(
            source=str(source),
            mode=str(payload.get("mode", "passive")),
            authorized_scope=list(payload.get("authorized_scope", [])),
        )

    @app.get("/api/v1/scans/{scan_id}")
    def read_scan(scan_id: str) -> dict[str, Any]:
        try:
            return service.get_scan(scan_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/api/v1/scans/{scan_id}/sarif")
    def read_scan_sarif(scan_id: str) -> dict[str, Any]:
        try:
            return service.get_sarif(scan_id)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
except ImportError:
    app = None  # FastAPI is optional in minimal test environments
