"""PDF-ready markdown/text summary exporter."""

from __future__ import annotations

from database.models.schema import ScanJobRecord


def export_pdf_summary(scan: ScanJobRecord) -> str:
    """Produces a structured executive summary suitable for PDF rendering."""
    lines = [
        f"VulnMind AI Security Report — Scan {scan.scan_id}",
        f"Target: {scan.repository_path}",
        f"Mode: {scan.mode}",
        f"Languages: {', '.join(scan.languages) or 'None'}",
        f"Total Findings: {len(scan.findings)}",
        "",
    ]
    for f in scan.findings:
        lines.append(
            f"- [{f.severity.upper()} | risk={f.risk_score} | {f.verification_classification}] "
            f"{f.title} ({f.file_path}:{f.start_line})"
        )
    return "\n".join(lines)
