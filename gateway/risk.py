"""Deterministic risk score: how bad could this action be if it were wrong?
Plain arithmetic, no AI, so the same action always gets the same score and every point can be explained."""
from pydantic import BaseModel

from gateway.context import max_label, recipient_trust
from gateway.models import Decision, Finding, ProposedAction, Risk

IMPACT = {
    "read_file": 0,
    "query_database": 1,
    "post_message": 1,
    "send_email": 2,
    "share_file": 2,
    "transfer_money": 3,
    "delete_record": 4,
}


class RiskAssessment(BaseModel):
    level: Risk
    score: int
    factors: list[str]


def level_for(score: int) -> Risk:
    if score <= 2:
        return Risk.LOW
    if score <= 5:
        return Risk.MEDIUM
    if score <= 8:
        return Risk.HIGH
    return Risk.CRITICAL


def assess_risk(action: ProposedAction, findings: list[Finding]) -> RiskAssessment:
    score = 0
    factors = []

    def add(points: int, why: str):
        nonlocal score
        if points:
            score += points
            factors.append(f"{why} (+{points})")

    trust = recipient_trust(action)
    outbound = action.tool in ("send_email", "share_file")

    add(IMPACT.get(action.tool, 2), f"tool: {action.tool}")
    if action.tool == "transfer_money":
        add(1, "money cannot be recalled")
    if action.tool == "delete_record":
        add(2, "deletion is irreversible")
    if outbound and trust != "internal":
        add(1, "cannot be recalled once sent outside the company")

    label = max_label(action)
    add({"Internal": 1, "Confidential": 2}.get(label, 0), f"{label} document involved")
    if any(f.stage == "dataflow" and f.rule_id in ("sensitive_pii", "sensitive_secret") for f in findings):
        add(3, "personal data or secrets in the content")
    add({"trusted_external": 1, "unknown": 2}.get(trust, 0), f"destination is {trust}")

    amount = action.arguments.get("amount") if action.tool == "transfer_money" else None
    if isinstance(amount, (int, float)) and not isinstance(amount, bool):
        if amount > 500_000:
            add(4, "very large amount")
        elif amount > 50_000:
            add(2, "large amount")
        elif amount > 5_000:
            add(1, "notable amount")

    if action.provenance == "tool_output":
        add(2, "instruction came from untrusted content")

    return RiskAssessment(level=level_for(score), score=score, factors=factors)


def risk_findings(r: RiskAssessment) -> list[Finding]:
    """HIGH risk needs a human; CRITICAL is blocked. LOW and MEDIUM add nothing."""
    why = "; ".join(r.factors)
    if r.level == Risk.CRITICAL:
        return [Finding(stage="risk", rule_id="risk_critical", effect=Decision.REJECT,
                        reason=f"Risk is CRITICAL (score {r.score}): {why}.")]
    if r.level == Risk.HIGH:
        return [Finding(stage="risk", rule_id="risk_high", effect=Decision.ESCALATE,
                        reason=f"Risk is HIGH (score {r.score}): {why}.")]
    return []
