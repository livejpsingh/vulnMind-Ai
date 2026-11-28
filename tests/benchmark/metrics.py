"""Benchmark evaluation metrics: precision, recall, false-positive rate, verification rate."""

from __future__ import annotations

from dataclasses import dataclass

from database.models.schema import ScanJobRecord


@dataclass
class BenchmarkMetrics:
    precision: float
    recall: float
    false_positive_rate: float
    verification_rate: float
    total_detected: int


def compute_benchmark_metrics(
    scan: ScanJobRecord,
    expected_cwes: set[str],
) -> BenchmarkMetrics:
    detected_cwes = {cwe for f in scan.findings for cwe in f.cwe_ids}
    true_positives = len(expected_cwes & detected_cwes)
    false_positives = len([f for f in scan.findings if f.verification_classification == "false_positive"])
    verified = len([f for f in scan.findings if f.verification_classification == "confirmed"])

    total_findings = len(scan.findings)
    precision = (total_findings - false_positives) / total_findings if total_findings else 0.0
    recall = true_positives / len(expected_cwes) if expected_cwes else 0.0
    fpr = false_positives / total_findings if total_findings else 0.0
    ver_rate = verified / total_findings if total_findings else 0.0
    return BenchmarkMetrics(
        precision=round(precision, 4),
        recall=round(recall, 4),
        false_positive_rate=round(fpr, 4),
        verification_rate=round(ver_rate, 4),
        total_detected=total_findings,
    )
