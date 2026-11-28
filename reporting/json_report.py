"""JSON and HTML report exporters."""

from __future__ import annotations

import html
import json
from dataclasses import asdict

from database.models.schema import ScanJobRecord


def export_json(scan: ScanJobRecord) -> str:
    return json.dumps(asdict(scan), indent=2)


def export_html(scan: ScanJobRecord) -> str:
    rows = "".join(
        f"<tr><td>{html.escape(f.severity)}</td><td>{f.risk_score}</td>"
        f"<td>{html.escape(f.title)}</td><td>{html.escape(f.file_path)}:{f.start_line}</td>"
        f"<td>{html.escape(f.status)}</td></tr>"
        for f in scan.findings
    )
    return (
        "<!doctype html><html><head><meta charset='utf-8'><title>VulnMind AI Report</title></head>"
        f"<body><h1>VulnMind AI Scan {html.escape(scan.scan_id)}</h1>"
        f"<p>Languages: {html.escape(', '.join(scan.languages))}</p>"
        "<table border='1'><thead><tr>"
        "<th>Severity</th><th>Risk</th><th>Finding</th><th>Location</th><th>Status</th>"
        "</tr></thead>"
        f"<tbody>{rows}</tbody></table></body></html>"
    )
