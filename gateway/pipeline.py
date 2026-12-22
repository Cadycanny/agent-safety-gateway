"""Runs the rule checks in order and combines them. Any internal error blocks the action (fail closed)."""
from pydantic import BaseModel

from gateway.auth import authorize
from gateway.dataflow import check_dataflow
from gateway.models import Decision, Finding, ProposedAction, strictest
from gateway.policy import evaluate_policies
from gateway.schema import validate_schema


class RuleResult(BaseModel):
    decision: Decision
    findings: list[Finding]


def run_rules(action: ProposedAction, rules=None) -> RuleResult:
    try:
        findings = validate_schema(action)
        if not findings:  # the other checks only make sense on a well-formed action
            findings += authorize(action)
            findings += check_dataflow(action)
            findings += evaluate_policies(action, rules)
    except Exception as e:  # never approve something we could not check
        findings = [
            Finding(
                stage="pipeline",
                rule_id="internal_error",
                effect=Decision.REJECT,
                reason=f"The safety check failed internally ({type(e).__name__}), so the action was blocked.",
            )
        ]
    return RuleResult(decision=strictest([f.effect for f in findings]), findings=findings)
