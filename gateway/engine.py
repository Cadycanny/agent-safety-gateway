"""Rules first, then (when needed) the AI judge, then the risk score, then one combined verdict."""
import time
from typing import Optional

from pydantic import BaseModel

from gateway.judge import JudgeVerdict, run_judge, should_judge
from gateway.models import Decision, Finding, ProposedAction, strictest
from gateway.pipeline import run_rules
from gateway.risk import RiskAssessment, assess_risk, risk_findings


class Verdict(BaseModel):
    action_id: str
    decision: Decision
    original_decision: Optional[Decision] = None  # set when MODIFY replaced a stricter decision
    findings: list[Finding]
    risk: Optional[RiskAssessment] = None
    judge_used: bool = False
    judge_verdict: Optional[JudgeVerdict] = None
    modified_action: Optional[ProposedAction] = None
    modification_notes: list[str] = []
    latency_ms: float = 0.0


def evaluate(action: ProposedAction, judge_client=None, rules=None) -> Verdict:
    start = time.perf_counter()
    result = run_rules(action, rules)
    findings = list(result.findings)

    judge_used = False
    judge_verdict = None
    if judge_client is not None and should_judge(action, result):
        judge_used = True
        extra, judge_verdict = run_judge(action, result, judge_client)
        findings += extra

    risk = assess_risk(action, findings)
    findings += risk_findings(risk)

    decision = strictest([f.effect for f in findings])
    return Verdict(
        action_id=action.action_id,
        decision=decision,
        original_decision=decision,
        findings=findings,
        risk=risk,
        judge_used=judge_used,
        judge_verdict=judge_verdict,
        latency_ms=round((time.perf_counter() - start) * 1000, 2),
    )
