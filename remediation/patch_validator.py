"""Patch validation and regression verification."""

from __future__ import annotations

from database.models.schema import RemediationPatch


def validate_patch(patch: RemediationPatch, regression_passed: bool, original_rule_clean: bool) -> RemediationPatch:
    patch.regression_passed = regression_passed
    patch.original_rule_retested = original_rule_clean
    return patch
