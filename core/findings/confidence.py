"""Confidence scoring separated from severity scoring."""

from __future__ import annotations

from database.models.schema import Finding


def adjust_confidence(
    finding: Finding,
    has_source_evidence: bool,
    independent_corroboration: int,
) -> str:
    """Adjust finding confidence based on verifiable evidence and scanner corroboration."""
    if independent_corroboration >= 2 and has_source_evidence:
        return "high"
    if has_source_evidence and finding.confidence in {"medium", "high"}:
        return finding.confidence
    if not has_source_evidence:
        return "low"
    return finding.confidence
