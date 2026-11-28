"""Core data models and finding lifecycle state machine for VulnMind AI."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import uuid4


class OperatingMode(StrEnum):
    PASSIVE = "passive"
    ASSISTED = "assisted"
    CONTROLLED_AUTONOMOUS = "controlled_autonomous"


class FindingStatus(StrEnum):
    CANDIDATE = "candidate"
    UNDER_INVESTIGATION = "under_investigation"
    EVIDENCE_SUPPORTED = "evidence_supported"
    VERIFIED = "verified"
    REMEDIATION_PROPOSED = "remediation_proposed"
    FIXED_AND_RETESTED = "fixed_and_retested"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED_RISK = "accepted_risk"
    NOT_REPRODUCIBLE = "not_reproducible"
    NEEDS_REVIEW = "needs_review"


VALID_STATUS_TRANSITIONS: dict[FindingStatus, set[FindingStatus]] = {
    FindingStatus.CANDIDATE: {
        FindingStatus.UNDER_INVESTIGATION,
        FindingStatus.FALSE_POSITIVE,
        FindingStatus.NEEDS_REVIEW,
    },
    FindingStatus.UNDER_INVESTIGATION: {
        FindingStatus.EVIDENCE_SUPPORTED,
        FindingStatus.FALSE_POSITIVE,
        FindingStatus.NOT_REPRODUCIBLE,
        FindingStatus.NEEDS_REVIEW,
    },
    FindingStatus.EVIDENCE_SUPPORTED: {
        FindingStatus.VERIFIED,
        FindingStatus.REMEDIATION_PROPOSED,
        FindingStatus.NOT_REPRODUCIBLE,
        FindingStatus.NEEDS_REVIEW,
        FindingStatus.ACCEPTED_RISK,
    },
    FindingStatus.VERIFIED: {
        FindingStatus.REMEDIATION_PROPOSED,
        FindingStatus.ACCEPTED_RISK,
    },
    FindingStatus.REMEDIATION_PROPOSED: {
        FindingStatus.FIXED_AND_RETESTED,
        FindingStatus.NEEDS_REVIEW,
    },
    FindingStatus.FIXED_AND_RETESTED: set(),
    FindingStatus.FALSE_POSITIVE: set(),
    FindingStatus.ACCEPTED_RISK: set(),
    FindingStatus.NOT_REPRODUCIBLE: {FindingStatus.NEEDS_REVIEW},
    FindingStatus.NEEDS_REVIEW: {
        FindingStatus.UNDER_INVESTIGATION,
        FindingStatus.FALSE_POSITIVE,
        FindingStatus.ACCEPTED_RISK,
        FindingStatus.REMEDIATION_PROPOSED,
    },
}


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"


class Confidence(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


def _now_iso() -> str:
    return datetime.now(UTC).isoformat()


@dataclass
class ScanContext:
    repository_path: str
    scan_id: str = field(default_factory=lambda: str(uuid4()))
    languages: list[str] = field(default_factory=list)
    authorized_scope: list[str] = field(default_factory=list)
    mode: OperatingMode = OperatingMode.PASSIVE
    disable_build_scripts: bool = True


@dataclass
class FindingEvidence:
    evidence_type: str
    source_file: str
    line_start: int
    line_end: int
    content: dict[str, Any] = field(default_factory=dict)
    id: str = field(default_factory=lambda: str(uuid4()))


@dataclass
class Finding:
    title: str
    rule_id: str
    severity: str
    confidence: str
    file_path: str
    start_line: int
    end_line: int
    description: str
    scanner: str
    cwe_ids: list[str] = field(default_factory=list)
    owasp_categories: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)
    status: str = FindingStatus.CANDIDATE.value
    verification_classification: str = "unverified"
    risk_score: float = 0.0
    reachability: str = "unknown"
    auth_required: bool | None = None
    id: str = field(default_factory=lambda: str(uuid4()))

    def transition_to(self, target: FindingStatus) -> None:
        current = FindingStatus(self.status)
        if target not in VALID_STATUS_TRANSITIONS[current]:
            raise ValueError(f"Invalid finding status transition: {current.value} -> {target.value}")
        self.status = target.value

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScannerExecutionRecord:
    scanner_name: str
    scanner_version: str
    ruleset_version: str
    exit_code: int
    success: bool
    execution_ms: int
    findings_count: int = 0
    error_message: str = ""
    config: dict[str, Any] = field(default_factory=dict)


@dataclass
class AttackPath:
    title: str
    finding_ids: list[str]
    reachability: str
    impact_summary: str
    assumptions: list[str] = field(default_factory=list)
    missing_evidence: list[str] = field(default_factory=list)
    id: str = field(default_factory=lambda: str(uuid4()))


@dataclass
class RemediationPatch:
    finding_id: str
    patch_diff: str
    explanation: str
    regression_passed: bool = False
    original_rule_retested: bool = False
    human_approved: bool = False
    id: str = field(default_factory=lambda: str(uuid4()))


@dataclass
class ScanJobRecord:
    scan_id: str
    repository_path: str
    mode: str
    status: str = "completed"
    languages: list[str] = field(default_factory=list)
    frameworks: list[str] = field(default_factory=list)
    tool_versions: dict[str, str] = field(default_factory=dict)
    model_versions: dict[str, str] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    attack_paths: list[AttackPath] = field(default_factory=list)
    scanner_records: list[ScannerExecutionRecord] = field(default_factory=list)
    remediations: list[RemediationPatch] = field(default_factory=list)
    created_at: str = field(default_factory=_now_iso)
