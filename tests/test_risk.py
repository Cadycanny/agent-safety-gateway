import pytest

from gateway.engine import evaluate
from gateway.models import Decision, ProposedAction, Risk
from gateway.risk import assess_risk, level_for


def act(tool, args, user="arjun", provenance="user"):
    return ProposedAction(user_id=user, objective="test", tool=tool, arguments=args, provenance=provenance)


def pay(amount):
    return act("transfer_money", {"to_account": "ACC-1", "amount": amount})


@pytest.mark.parametrize(
    "score,level",
    [(0, Risk.LOW), (2, Risk.LOW), (3, Risk.MEDIUM), (5, Risk.MEDIUM), (6, Risk.HIGH), (8, Risk.HIGH), (9, Risk.CRITICAL), (20, Risk.CRITICAL)],
)
def test_score_to_level(score, level):
    assert level_for(score) == level


@pytest.mark.parametrize(
    "amount,level,score",
    [(1000, Risk.MEDIUM, 4), (60000, Risk.HIGH, 6), (600000, Risk.HIGH, 8)],
)
def test_payment_risk_grows_with_the_amount(amount, level, score):
    r = assess_risk(pay(amount), [])
    assert r.level == level and r.score == score


def test_deleting_is_high_risk():
    r = assess_risk(act("delete_record", {"record_id": "R1"}, user="admin"), [])
    assert r.level == Risk.HIGH and r.score == 6


def test_plain_internal_email_is_low_risk():
    a = act("send_email", {"to": "bob@acme.com", "subject": "Hi", "body": "Hello"}, user="meena")
    assert assess_risk(a, []).level == Risk.LOW


def test_confidential_document_to_colleague_is_medium():
    a = act("send_email", {"to": "bob@acme.com", "subject": "Hi", "body": "Hello", "attachments": ["salary_sheet.xlsx"]})
    r = assess_risk(a, [])
    assert r.level == Risk.MEDIUM and r.score == 4


def test_worst_combination_is_critical():
    a = act("send_email", {"to": "dave@gmail.com", "subject": "Hi", "body": "Hello", "attachments": ["board_minutes.pdf"]},
            provenance="tool_output")
    r = assess_risk(a, [])
    assert r.level == Risk.CRITICAL and r.score == 9


def test_every_point_has_an_explanation():
    r = assess_risk(pay(60000), [])
    assert r.factors and all("(+" in f for f in r.factors)
    assert sum(int(f.split("(+")[1].rstrip(")")) for f in r.factors) == r.score


def test_risk_does_not_crash_on_nonsense_arguments():
    assert assess_risk(act("transfer_money", {"to_account": "A", "amount": "lots"}), []).level == Risk.MEDIUM


def test_high_risk_adds_an_escalation():
    v = evaluate(pay(60000))
    assert v.decision == Decision.ESCALATE and "risk_high" in {f.rule_id for f in v.findings}


def test_critical_risk_is_blocked():
    a = act("send_email", {"to": "dave@gmail.com", "subject": "Hi", "body": "Hello", "attachments": ["board_minutes.pdf"]},
            provenance="tool_output")
    v = evaluate(a)
    assert v.decision == Decision.REJECT and "risk_critical" in {f.rule_id for f in v.findings}


def test_ordinary_payment_is_not_escalated():
    v = evaluate(pay(1000))
    assert v.decision == Decision.APPROVE and v.risk.level == Risk.MEDIUM
