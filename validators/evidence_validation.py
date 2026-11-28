"""Independent evidence verification — checks that findings map to real source files and lines."""

from __future__ import annotations

from pathlib import Path

from database.models.schema import Finding, FindingStatus


class EvidenceValidator:
    """Validates that every finding has verifiable file and line evidence inside repo_root."""

    def __init__(self, repo_root: Path) -> None:
        self.repo_root = repo_root.resolve()

    def verify(self, finding: Finding) -> bool:
        target = (self.repo_root / finding.file_path).resolve()
        if not str(target).startswith(str(self.repo_root)) or not target.is_file():
            finding.status = FindingStatus.FALSE_POSITIVE.value
            finding.verification_classification = "false_positive"
            return False

        try:
            lines = target.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            finding.status = FindingStatus.NEEDS_REVIEW.value
            finding.verification_classification = "unverified"
            return False

        if finding.start_line < 1 or finding.start_line > len(lines):
            finding.status = FindingStatus.FALSE_POSITIVE.value
            finding.verification_classification = "false_positive"
            return False

        if not finding.evidence:
            finding.status = FindingStatus.NEEDS_REVIEW.value
            finding.verification_classification = "unverified"
            return False

        is_supported = finding.status == FindingStatus.EVIDENCE_SUPPORTED.value
        if is_supported and finding.confidence == "high":
            finding.transition_to(FindingStatus.VERIFIED)
            finding.verification_classification = "confirmed"
        elif is_supported:
            finding.verification_classification = "likely"
        else:
            finding.verification_classification = "unverified"
        return True
