"""Regression validation helper."""

from __future__ import annotations

from database.models.schema import RemediationPatch


def verify_remediation_regression(patch: RemediationPatch, tests_passed: bool, rule_clean: bool) -> bool:
    patch.regression_passed = tests_passed
    patch.original_rule_retested = rule_clean
    return tests_passed and rule_clean
