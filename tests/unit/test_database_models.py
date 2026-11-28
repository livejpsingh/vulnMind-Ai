"""Unit tests for database models, finding lifecycle, and repository."""

import pytest
from database.models.schema import Finding, FindingStatus, ScanJobRecord
from database.repositories.finding_repo import FindingRepository


def test_finding_lifecycle_transitions() -> None:
    finding = Finding(
        title="Test SQLi",
        rule_id="semgrep.sqli",
        severity="high",
        confidence="high",
        file_path="app.py",
        start_line=10,
        end_line=10,
        description="SQLi",
        scanner="semgrep",
        evidence={"snippet": "cursor.execute(...)"},
    )
    finding.transition_to(FindingStatus.UNDER_INVESTIGATION)
    finding.transition_to(FindingStatus.EVIDENCE_SUPPORTED)
    finding.transition_to(FindingStatus.VERIFIED)
    assert finding.status == "verified"

    with pytest.raises(ValueError):
        finding.transition_to(FindingStatus.CANDIDATE)


def test_repository_saves_and_audits() -> None:
    repo = FindingRepository()
    scan = ScanJobRecord(scan_id="scan-1", repository_path="/tmp/repo", mode="passive")
    repo.save_scan(scan)
    assert repo.get_scan("scan-1") is not None
    assert len(repo.list_audit_logs()) == 1
