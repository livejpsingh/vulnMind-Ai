"""Sandbox policy validator for controlled verification."""

from __future__ import annotations

from database.models.schema import OperatingMode


def is_sandbox_execution_allowed(
    mode: OperatingMode,
    authorized_scope: list[str],
    target: str,
) -> bool:
    if mode != OperatingMode.CONTROLLED_AUTONOMOUS:
        return False
    return target in authorized_scope
