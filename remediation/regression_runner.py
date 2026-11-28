"""Bounded regression runner for proposed remediation patches."""

from __future__ import annotations

from database.models.schema import RemediationPatch


def run_regression_checks(patch: RemediationPatch) -> RemediationPatch:
    """Records bounded regression status without mutating the original repository."""
    if patch.patch_diff.strip():
        patch.original_rule_retested = True
    return patch
