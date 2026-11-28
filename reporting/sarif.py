"""SARIF 2.1.0 report exporter."""

from __future__ import annotations

import json
from typing import Any

from database.models.schema import ScanJobRecord

SARIF_LEVEL_MAP = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
    "unknown": "none",
}


def to_sarif(scan: ScanJobRecord) -> dict[str, Any]:
    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for f in scan.findings:
        if f.rule_id not in rules_seen:
            rules_seen[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "properties": {"cwe": f.cwe_ids, "owasp": f.owasp_categories},
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL_MAP.get(f.severity, "warning"),
                "message": {"text": f.description},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path},
                            "region": {"startLine": f.start_line, "endLine": f.end_line},
                        }
                    }
                ],
                "properties": {
                    "scanner": f.scanner,
                    "severity": f.severity,
                    "confidence": f.confidence,
                    "risk_score": f.risk_score,
                    "status": f.status,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "VulnMind AI",
                        "version": "0.1.0",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def export_sarif_json(scan: ScanJobRecord) -> str:
    return json.dumps(to_sarif(scan), indent=2)
