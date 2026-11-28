"""Unit tests for ScannerAdapter, fail-closed ScannerManager, and deterministic risk scoring."""

from core.findings.risk_scoring import calculate_risk_score
from database.models.schema import Finding, ScanContext
from scanners.base import ScannerAdapter, ScannerManager


class FailingScanner(ScannerAdapter):
    def scanner_name(self) -> str:
        return "failing-scanner"

    async def scan(self, context: ScanContext) -> list[Finding]:
        raise RuntimeError("binary exited with code 2")


def test_scanner_manager_fails_closed() -> None:
    manager = ScannerManager([FailingScanner()])
    coro = manager.run_all(ScanContext(repository_path="."))
    try:
        while True:
            coro.send(None)
    except StopIteration as stop:
        findings, records = stop.value
    assert findings == []
    assert len(records) == 1
    assert records[0].success is False
    assert records[0].exit_code == 1
    assert "code 2" in records[0].error_message


def test_deterministic_risk_scoring_separates_severity_and_confidence() -> None:
    high_conf = Finding(
        title="Confirmed Deser",
        rule_id="r1",
        severity="critical",
        confidence="high",
        file_path="a.py",
        start_line=1,
        end_line=1,
        description="d",
        scanner="joern",
        status="verified",
        reachability="external",
        auth_required=False,
    )
    low_conf_unreachable = Finding(
        title="Unreachable",
        rule_id="r2",
        severity="critical",
        confidence="low",
        file_path="b.py",
        start_line=1,
        end_line=1,
        description="d",
        scanner="semgrep",
        reachability="unreachable",
        auth_required=True,
    )
    assert calculate_risk_score(high_conf) > calculate_risk_score(low_conf_unreachable)
