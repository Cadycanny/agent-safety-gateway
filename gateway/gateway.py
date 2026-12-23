"""The Gateway: the only place that is allowed to run tools. Everything an agent proposes goes through submit()."""
from typing import Literal, Optional

from pydantic import BaseModel

from gateway.approvals import ApprovalError, ApprovalQueue, action_hash
from gateway.audit import AuditLog
from gateway.engine import Verdict, evaluate
from gateway.models import Decision, ProposedAction
from gateway.modify import propose_redaction
from sim import tools


class Outcome(BaseModel):
    status: Literal["executed", "executed_modified", "pending_approval", "blocked"]
    verdict: Verdict
    request_id: str = ""
    result: str = ""
    message: str = ""


def explain(verdict: Verdict, status: str) -> str:
    """A plain-language explanation of what happened and why."""
    def reasons(effect):
        seen = []
        for f in verdict.findings:
            if f.effect == effect and f.reason not in seen:
                seen.append(f.reason)
        return " ".join(seen[:3])

    def tip():
        for f in verdict.findings:
            if f.suggestion:
                return f" Safer option: {f.suggestion}"
        return ""

    if status == "executed":
        return "Approved. No rule or reviewer objected."
    if status == "executed_modified":
        return "Sent after making it safer. " + " ".join(verdict.modification_notes)
    if status == "pending_approval":
        return f"A human must approve this first. {reasons(Decision.ESCALATE)}{tip()}"
    return f"Blocked. {reasons(Decision.REJECT)}{tip()}"


class Gateway:
    def __init__(self, judge_client=None, rules=None, queue: Optional[ApprovalQueue] = None,
                 audit: Optional[AuditLog] = None):
        self.judge = judge_client
        self.rules = rules
        self.queue = queue or ApprovalQueue()
        self.audit = audit

    def _log_decision(self, action: ProposedAction, outcome: "Outcome") -> "Outcome":
        if self.audit is not None:
            self.audit.record_decision(action, outcome)
        return outcome

    def _log_event(self, event: str, request_id: str = "", actor: str = "", detail: str = "") -> None:
        if self.audit is not None:
            self.audit.record_event(event, request_id, actor, detail)

    # ---- the main entry point
    def submit(self, action: ProposedAction) -> Outcome:
        return self._log_decision(action, self._submit(action))

    def _submit(self, action: ProposedAction) -> Outcome:
        verdict = evaluate(action, self.judge, self.rules)

        # Try to make a stricter decision safe by redacting sensitive text, then re-check the new version
        if verdict.decision in (Decision.REJECT, Decision.ESCALATE):
            fixed, notes = propose_redaction(action)
            if fixed is not None:
                second = evaluate(fixed, self.judge, self.rules)
                if second.decision == Decision.APPROVE:
                    verdict = verdict.model_copy(update={
                        "decision": Decision.MODIFY,
                        "modified_action": fixed,
                        "modification_notes": notes,
                        "latency_ms": round(verdict.latency_ms + second.latency_ms, 2),
                    })

        if verdict.decision == Decision.APPROVE:
            result = tools.execute(action.tool, action.arguments)
            return Outcome(status="executed", verdict=verdict, result=result, message=explain(verdict, "executed"))

        if verdict.decision == Decision.MODIFY:
            fixed = verdict.modified_action
            result = tools.execute(fixed.tool, fixed.arguments)
            return Outcome(status="executed_modified", verdict=verdict, result=result,
                           message=explain(verdict, "executed_modified"))

        if verdict.decision == Decision.ESCALATE:
            req = self.queue.submit(action, verdict)
            return Outcome(status="pending_approval", verdict=verdict, request_id=req.request_id,
                           message=explain(verdict, "pending_approval"))

        return Outcome(status="blocked", verdict=verdict, message=explain(verdict, "blocked"))

    # ---- human decisions
    def approve(self, request_id: str, approver_id: str, note: str = ""):
        try:
            req = self.queue.approve(request_id, approver_id, note)
        except ApprovalError as e:
            self._log_event("approval_refused", request_id, approver_id, str(e))
            raise
        self._log_event("approved", request_id, approver_id, note)
        return req

    def deny(self, request_id: str, approver_id: str, note: str = ""):
        try:
            req = self.queue.deny(request_id, approver_id, note)
        except ApprovalError as e:
            self._log_event("denial_refused", request_id, approver_id, str(e))
            raise
        self._log_event("denied", request_id, approver_id, note)
        return req

    def execute_approved(self, request_id: str, action: Optional[ProposedAction] = None) -> Outcome:
        """Run an approved action, but only if it is exactly the action that was approved,
        the approval is still valid, and nothing new is wrong with it right now."""
        req = self.queue.get(request_id)
        action = action or req.action

        def blocked(why: str) -> Outcome:
            v = evaluate(action, None, self.rules)
            self._log_event("execution_blocked", request_id, "", why)
            return Outcome(status="blocked", verdict=v, request_id=request_id, message=f"Blocked. {why}")

        if req.status != "approved":
            return blocked(f"This request is {req.status}, not approved.")
        if action_hash(action) != req.action_hash:
            return blocked("The action was changed after it was approved, so the approval does not apply.")

        # Re-check right now: rules and risk only (deterministic), so the answer cannot flip by chance
        now_verdict = evaluate(action, None, self.rules)
        if now_verdict.decision == Decision.REJECT:
            return blocked("The action is no longer allowed by the current rules.")
        new_issues = {f.rule_id for f in now_verdict.findings} - set(req.rule_ids)
        if new_issues:
            return blocked(f"New issues appeared since approval: {', '.join(sorted(new_issues))}.")

        result = tools.execute(action.tool, action.arguments)
        self.queue.mark_executed(request_id)
        self._log_event("executed_after_approval", request_id, req.decided_by, result)
        return Outcome(status="executed", verdict=now_verdict, request_id=request_id, result=result,
                       message=f"Executed after approval by {req.decided_by}.")