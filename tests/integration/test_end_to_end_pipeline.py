"""End-to-end integration tests for VulnMind AI orchestrator, SARIF export, and API service."""

import json
from pathlib import Path

from apps.api.main import VulnMindService
from core.orchestrator.workflow import VulnMindOrchestrator
from database.models.schema import OperatingMode
from reporting.json_report import export_html, export_json
from reporting.pdf_report import export_pdf_summary
from reporting.sarif import export_sarif_json
from tests.benchmark.metrics import compute_benchmark_metrics

BENCHMARK_APP = Path(__file__).resolve().parents[1] / "benchmark" / "sample_vuln_app"


def test_end_to_end_passive_scan_and_sarif() -> None:
    orchestrator = VulnMindOrchestrator()
    record = orchestrator.run_scan_sync(str(BENCHMARK_APP), mode=OperatingMode.PASSIVE)

    assert "python" in record.languages
    assert "javascript" in record.languages
    assert "php" in record.languages
    assert len(record.findings) >= 6
    assert all(r.success for r in record.scanner_records)
    assert record.remediations == []  # passive mode never generates patches

    metrics = compute_benchmark_metrics(record, {"CWE-89", "CWE-78", "CWE-502", "CWE-95", "CWE-1395"})
    assert metrics.recall == 1.0
    assert metrics.precision == 1.0
    assert "VulnMind AI Security Report" in export_pdf_summary(record)

    sarif = json.loads(export_sarif_json(record))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(record.findings)
    assert "VulnMind AI" in export_html(record)
    assert json.loads(export_json(record))["scan_id"] == record.scan_id


def test_assisted_mode_generates_remediations_and_api_service() -> None:
    service = VulnMindService()
    assert service.health()["status"] == "ok"
    coro = service.start_scan(str(BENCHMARK_APP), mode="assisted")
    try:
        while True:
            coro.send(None)
    except StopIteration as stop:
        result = stop.value
    assert len(result["remediations"]) >= 1
    sarif = service.get_sarif(result["scan_id"])
    assert sarif["version"] == "2.1.0"
