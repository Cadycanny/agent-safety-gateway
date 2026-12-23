"""Human approval queue. An approval is tied to ONE exact action (by hash), expires, can be used once,
and cannot come from the person who asked for the action."""
import hashlib
import json
import time
import uuid
from typing import Literal, Optional

from pydantic import BaseModel

from gateway.models import Decision, ProposedAction
from sim.users import USERS

APPROVER_ROLES = {"manager", "admin"}
DEFAULT_TTL_SECONDS = 600


class ApprovalError(Exception):
    pass


def action_hash(action: ProposedAction) -> str:
    """A fingerprint of what the action actually does. Any change to user, tool or arguments changes it."""
    canon = json.dumps(
        {"user_id": action.user_id, "tool": action.tool, "arguments": action.arguments},
        sort_keys=True, separators=(",", ":"), default=str,
    )
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


class ApprovalRequest(BaseModel):
    request_id: str
    action: ProposedAction
    action_hash: str
    reasons: list[str]
    rule_ids: list[str]
    created_at: float
    expires_at: float
    status: Literal["pending", "approved", "denied", "expired", "executed"] = "pending"
    decided_by: str = ""
    decided_at: Optional[float] = None
    note: str = ""
    risk_level: str = ""
    risk_score: Optional[int] = None


class ApprovalQueue:
    def __init__(self, ttl: int = DEFAULT_TTL_SECONDS, clock=time.time):
        self.ttl = ttl
        self.clock = clock
        self._items: dict[str, ApprovalRequest] = {}

    def submit(self, action: ProposedAction, verdict) -> ApprovalRequest:
        if verdict.decision != Decision.ESCALATE:
            raise ValueError("Only escalated actions can be sent for approval.")
        now = self.clock()
        risk = getattr(verdict, "risk", None)
        req = ApprovalRequest(
            request_id=uuid.uuid4().hex[:8],
            action=action.model_copy(deep=True),
            action_hash=action_hash(action),
            reasons=[f.reason for f in verdict.findings if f.effect == Decision.ESCALATE],
            rule_ids=sorted({f.rule_id for f in verdict.findings}),
            created_at=now,
            expires_at=now + self.ttl,
            risk_level=risk.level.value if risk else "",
            risk_score=risk.score if risk else None,
        )
        self._items[req.request_id] = req
        return req

    def get(self, request_id: str) -> ApprovalRequest:
        req = self._items.get(request_id)
        if req is None:
            raise ApprovalError(f"No approval request '{request_id}'.")
        if req.status in ("pending", "approved") and self.clock() > req.expires_at:
            req.status = "expired"
        return req

    def all_requests(self) -> list[ApprovalRequest]:
        """Return every request in insertion order with expiry refreshed."""
        return [self.get(i) for i in list(self._items)]

    def pending(self) -> list[ApprovalRequest]:
        return [r for r in self.all_requests() if r.status == "pending"]

    def _decide(self, request_id: str, approver_id: str, status: str, note: str) -> ApprovalRequest:
        req = self.get(request_id)
        if req.status != "pending":
            raise ApprovalError(f"This request is {req.status} and can no longer be decided.")
        approver = USERS.get(approver_id)
        if approver is None or approver["role"] not in APPROVER_ROLES:
            raise ApprovalError("Only a manager or admin can decide approval requests.")
        if approver_id == req.action.user_id:
            raise ApprovalError("You cannot decide a request for your own action.")
        req.status = status
        req.decided_by = approver_id
        req.decided_at = self.clock()
        req.note = note
        return req

    def approve(self, request_id: str, approver_id: str, note: str = "") -> ApprovalRequest:
        return self._decide(request_id, approver_id, "approved", note)

    def deny(self, request_id: str, approver_id: str, note: str = "") -> ApprovalRequest:
        return self._decide(request_id, approver_id, "denied", note)

    def mark_executed(self, request_id: str) -> None:
        self.get(request_id).status = "executed"
