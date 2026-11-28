"""Confidence scoring and cross-scanner finding correlation."""

from __future__ import annotations

from collections import defaultdict

from core.findings.confidence import adjust_confidence
from database.models.schema import AttackPath, Finding


class FindingCorrelator:
    """Correlates findings across scanners and builds attack-path hypotheses."""

    def correlate(self, findings: list[Finding]) -> tuple[list[Finding], list[AttackPath]]:
        by_location: dict[tuple[str, int], list[Finding]] = defaultdict(list)
        for f in findings:
            by_location[(f.file_path, f.start_line)].append(f)

        for group in by_location.values():
            if len(group) > 1:
                scanners = sorted({f.scanner for f in group})
                for f in group:
                    f.confidence = adjust_confidence(f, bool(f.evidence), len(scanners))
                    f.evidence["corroborated_by"] = scanners

        attack_paths: list[AttackPath] = []
        auth_findings = [f for f in findings if any(c in {"CWE-287", "CWE-306", "CWE-862"} for c in f.cwe_ids)]
        sink_cwes = {"CWE-89", "CWE-78", "CWE-502", "CWE-95", "CWE-918"}
        sink_findings = [f for f in findings if any(c in sink_cwes for c in f.cwe_ids)]

        if auth_findings and sink_findings:
            attack_paths.append(
                AttackPath(
                    title="Unauthenticated or weak-auth path to high-impact sink",
                    finding_ids=[auth_findings[0].id, sink_findings[0].id],
                    reachability="hypothesized",
                    impact_summary=(
                        f"Weakness in {auth_findings[0].file_path} may allow reaching "
                        f"{sink_findings[0].rule_id} in {sink_findings[0].file_path}."
                    ),
                    assumptions=["Route exposure confirmed by Recon Agent"],
                    missing_evidence=["Dynamic reachability trace in isolated test"],
                )
            )
        elif len(sink_findings) >= 2:
            attack_paths.append(
                AttackPath(
                    title="Multiple high-severity sink exposures in codebase",
                    finding_ids=[f.id for f in sink_findings[:3]],
                    reachability="partial",
                    impact_summary="Multiple dangerous sinks discovered across application modules.",
                    assumptions=["Entry points accept untrusted user input"],
                    missing_evidence=["End-to-end taint verification"],
                )
            )

        return findings, attack_paths
