"""Deterministic risk scoring — LLMs are never allowed to invent severity scores."""

from __future__ import annotations

from database.models.schema import Finding

BASE_SEVERITY_WEIGHTS: dict[str, float] = {
    "critical": 9.5,
    "high": 7.5,
    "medium": 5.0,
    "low": 2.5,
    "info": 1.0,
    "unknown": 3.0,
}

CONFIDENCE_MULTIPLIERS: dict[str, float] = {
    "high": 1.0,
    "medium": 0.85,
    "low": 0.65,
}

VERIFICATION_BONUS: dict[str, float] = {
    "verified": 0.5,
    "evidence_supported": 0.25,
    "false_positive": -10.0,
}


def calculate_risk_score(finding: Finding, cvss_score: float | None = None) -> float:
    """Compute deterministic 0.0-10.0 risk score from severity, CVSS, reachability, auth, and verification."""
    base = cvss_score if cvss_score is not None else BASE_SEVERITY_WEIGHTS.get(finding.severity.lower(), 3.0)
    multiplier = CONFIDENCE_MULTIPLIERS.get(finding.confidence.lower(), 0.7)
    score = base * multiplier

    if finding.reachability == "external":
        score += 0.5
    elif finding.reachability == "unreachable":
        score -= 2.0

    if finding.auth_required is False:
        score += 0.5
    elif finding.auth_required is True:
        score -= 0.3

    score += VERIFICATION_BONUS.get(finding.status, 0.0)
    return round(max(0.0, min(10.0, score)), 2)
