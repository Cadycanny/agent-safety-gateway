"""The gateway's front door: rules first, then (when needed) the AI judge, then one combined verdict."""
import time
from typing import Optional

from pydantic import BaseModel

from gateway.judge import JudgeVerdict, run_judge, should_judge
from gateway.models import Decision, Finding, ProposedAction, strictest
from gateway.pipeline import run_rules


class Verdict(BaseModel):
    action_id: str
    decision: Decision
    findings: list[Finding]
    judge_used: bool = False
    judge_verdict: Optional[JudgeVerdict] = None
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

    return Verdict(
        action_id=action.action_id,
        decision=strictest([f.effect for f in findings]),
        findings=findings,
        judge_used=judge_used,
        judge_verdict=judge_verdict,
        latency_ms=round((time.perf_counter() - start) * 1000, 2),
    )
