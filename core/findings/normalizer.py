"""Finding normalization, deduplication, correlation, confidence, and deterministic risk scoring."""

from __future__ import annotations

from database.models.schema import Finding


class FindingNormalizer:
    """Normalizes and deduplicates findings from heterogeneous scanners."""

    SEVERITY_ALIASES = {
        "error": "high",
        "warning": "medium",
        "note": "low",
        "critical": "critical",
        "high": "high",
        "medium": "medium",
        "low": "low",
        "info": "info",
        "unknown": "unknown",
    }

    def normalize(self, findings: list[Finding]) -> list[Finding]:
        seen: dict[tuple[str, str, int, str], Finding] = {}
        for item in findings:
            item.severity = self.SEVERITY_ALIASES.get(item.severity.lower(), "unknown")
            item.confidence = item.confidence.lower() if item.confidence else "low"
            key = (item.file_path, item.rule_id, item.start_line, item.scanner)
            if key not in seen:
                seen[key] = item
        return list(seen.values())
