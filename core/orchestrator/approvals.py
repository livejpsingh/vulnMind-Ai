"""Human-in-the-loop approval gates and operating mode guardrails."""

from __future__ import annotations

from dataclasses import dataclass, field
from uuid import uuid4

from database.models.schema import OperatingMode


@dataclass
class ApprovalRequest:
    action: str
    reason: str
    resource_id: str
    approved: bool | None = None
    id: str = field(default_factory=lambda: str(uuid4()))


class ApprovalGate:
    """Enforces human approval for potentially disruptive verification and patch application."""

    def __init__(self) -> None:
        self._requests: dict[str, ApprovalRequest] = {}

    def check_permission(self, mode: OperatingMode, action: str, authorized_scope: list[str]) -> tuple[bool, str]:
        if mode == OperatingMode.PASSIVE:
            if action in {"controlled_verification", "patch_application"}:
                return False, f"Action '{action}' is blocked in passive mode."
            return True, "allowed_in_passive"

        if mode == OperatingMode.ASSISTED:
            if action == "controlled_verification":
                return False, "Controlled verification requires explicit human approval in assisted mode."
            return True, "allowed_with_review"

        if mode == OperatingMode.CONTROLLED_AUTONOMOUS:
            if action == "controlled_verification" and not authorized_scope:
                return False, "Controlled autonomous verification requires non-empty authorized_scope."
            return True, "allowed_in_authorized_scope"

        return False, "Unknown operating mode."

    def create_request(self, action: str, reason: str, resource_id: str) -> ApprovalRequest:
        req = ApprovalRequest(action=action, reason=reason, resource_id=resource_id)
        self._requests[req.id] = req
        return req

    def decide(self, approval_id: str, approved: bool) -> ApprovalRequest:
        req = self._requests.get(approval_id)
        if req is None:
            raise KeyError(f"Unknown approval_id: {approval_id}")
        req.approved = approved
        return req

    def list_requests(self) -> list[ApprovalRequest]:
        return list(self._requests.values())
