"""Explicit workflow state for the VulnMind AI LangGraph-compatible orchestrator."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from database.models.schema import (
    AttackPath,
    Finding,
    OperatingMode,
    RemediationPatch,
    ScannerExecutionRecord,
)


@dataclass
class WorkflowState:
    scan_id: str
    repository_path: str
    mode: OperatingMode = OperatingMode.PASSIVE
    authorized_scope: list[str] = field(default_factory=list)
    languages: dict[str, int] = field(default_factory=dict)
    frameworks: list[str] = field(default_factory=list)
    apis: list[str] = field(default_factory=list)
    databases: list[str] = field(default_factory=list)
    infrastructure: list[str] = field(default_factory=list)
    build_manifests: list[str] = field(default_factory=list)
    scanner_records: list[ScannerExecutionRecord] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    attack_paths: list[AttackPath] = field(default_factory=list)
    remediations: list[RemediationPatch] = field(default_factory=list)
    agent_history: list[dict[str, Any]] = field(default_factory=list)
    approval_requests: list[dict[str, Any]] = field(default_factory=list)
    status: str = "initialized"
