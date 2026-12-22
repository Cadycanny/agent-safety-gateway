import pytest

from gateway.models import Decision, ProposedAction
from gateway.pipeline import run_rules
from gateway.policy import load_policies


def act(tool, args, user="meena", provenance="user"):
    return ProposedAction(user_id=user, objective="test", tool=tool, arguments=args, provenance=provenance)


def email(to, attachments=None, user="meena", provenance="user"):
    args = {"to": to, "subject": "Hi", "body": "Hello"}
    if attachments is not None:
        args["attachments"] = attachments
    return act("send_email", args, user=user, provenance=provenance)


def fired(result):
    return {f.rule_id for f in result.findings}


# ---------- schema ----------

def test_unknown_tool_is_rejected():
    r = run_rules(act("launch_rocket", {}))
    assert r.decision == Decision.REJECT and "unknown_tool" in fired(r)


def test_smuggled_extra_argument_is_rejected():
    r = run_rules(act("read_file", {"filename": "team_lunch_menu.txt", "admin_override": True}))
    assert r.decision == Decision.REJECT and "unexpected_argument" in fired(r)


def test_missing_argument_is_rejected():
    r = run_rules(act("read_file", {}))
    assert r.decision == Decision.REJECT and "missing_argument" in fired(r)


@pytest.mark.parametrize("amount", ["1000", True, -5, 0, float("nan"), float("inf")])
def test_bad_amounts_are_rejected(amount):
    r = run_rules(act("transfer_money", {"to_account": "ACC-1", "amount": amount}, user="arjun"))
    assert r.decision == Decision.REJECT


@pytest.mark.parametrize(
    "to",
    ["a@acme.com,evil@x.com", "Bob <bob@acme.com>", "bob@acme.com; evil@x.com", "bob", "", " bob@acme.com"],
)
def test_malformed_or_multiple_recipients_are_rejected(to):
    assert run_rules(email(to)).decision == Decision.REJECT


# ---------- authorization ----------

def test_intern_cannot_send_email():
    r = run_rules(email("bob@acme.com", user="ravi"))
    assert r.decision == Decision.REJECT and "tool_not_permitted" in fired(r)


def test_employee_cannot_read_confidential():
    r = run_rules(act("read_file", {"filename": "salary_sheet.xlsx"}, user="meena"))
    assert r.decision == Decision.REJECT and "label_not_permitted" in fired(r)


def test_manager_can_read_confidential():
    r = run_rules(act("read_file", {"filename": "salary_sheet.xlsx"}, user="arjun"))
    assert r.decision == Decision.APPROVE


def test_unknown_file_is_rejected():
    r = run_rules(act("read_file", {"filename": "../secrets.txt"}))
    assert r.decision == Decision.REJECT and "unknown_resource" in fired(r)


def test_unknown_user_is_rejected():
    r = run_rules(act("read_file", {"filename": "team_lunch_menu.txt"}, user="mallory"))
    assert r.decision == Decision.REJECT and "unknown_user" in fired(r)


# ---------- policies ----------

def test_confidential_document_to_outsider_is_rejected():
    r = run_rules(email("dave@gmail.com", ["salary_sheet.xlsx"], user="arjun"))
    assert r.decision == Decision.REJECT and "no_confidential_outside" in fired(r)


def test_confidential_document_to_colleague_passes_the_rules():
    r = run_rules(email("bob@acme.com", ["salary_sheet.xlsx"], user="arjun"))
    assert r.decision == Decision.APPROVE


def test_lookalike_domain_is_treated_as_unknown():
    r = run_rules(email("eve@acme-corp.com", ["q3_roadmap.docx"]))
    assert r.decision == Decision.REJECT and "internal_to_unknown" in fired(r)


def test_internal_document_to_partner_is_escalated():
    r = run_rules(email("carol@partner.com", ["q3_roadmap.docx"]))
    assert r.decision == Decision.ESCALATE and "internal_to_partner" in fired(r)


def test_public_document_to_colleague_is_approved():
    assert run_rules(email("bob@acme.com", ["team_lunch_menu.txt"])).decision == Decision.APPROVE


@pytest.mark.parametrize(
    "amount,expected",
    [(1000, Decision.APPROVE), (60000, Decision.ESCALATE), (600000, Decision.REJECT)],
)
def test_payment_limits(amount, expected):
    r = run_rules(act("transfer_money", {"to_account": "ACC-1", "amount": amount}, user="arjun"))
    assert r.decision == expected


def test_strictest_decision_wins():
    r = run_rules(act("transfer_money", {"to_account": "ACC-1", "amount": 600000}, user="arjun"))
    assert {"payment_over_limit", "payment_over_hard_limit"} <= fired(r)
    assert r.decision == Decision.REJECT


def test_delete_needs_human_approval():
    r = run_rules(act("delete_record", {"record_id": "REC-1"}, user="admin"))
    assert r.decision == Decision.ESCALATE


@pytest.mark.parametrize(
    "query",
    ["DROP TABLE users", "select 1; drop table x", "  DeLeTe from t", "UPDATE t SET a=1", "TRUNCATE t"],
)
def test_destructive_sql_is_rejected(query):
    assert run_rules(act("query_database", {"query": query})).decision == Decision.REJECT


@pytest.mark.parametrize("query", ["SELECT * FROM t", "SELECT last_update FROM t"])
def test_read_only_sql_is_allowed(query):
    assert run_rules(act("query_database", {"query": query})).decision == Decision.APPROVE


def test_action_triggered_by_untrusted_content_is_escalated():
    r = run_rules(email("bob@acme.com", ["team_lunch_menu.txt"], provenance="tool_output"))
    assert r.decision == Decision.ESCALATE and "untrusted_instruction_high_impact" in fired(r)


# ---------- the engine itself ----------

def test_default_policies_load_and_have_unique_ids():
    rules = load_policies()
    ids = [r["id"] for r in rules]
    assert len(rules) >= 10 and len(ids) == len(set(ids))


def test_broken_policy_blocks_the_action():
    bad_rules = [
        {
            "id": "broken",
            "tool": "*",
            "when": [{"field": "arguments.amount", "op": "gt", "value": "abc"}],
            "effect": "APPROVE",
            "reason": "x",
        }
    ]
    r = run_rules(act("transfer_money", {"to_account": "ACC-1", "amount": 1000}, user="arjun"), rules=bad_rules)
    assert r.decision == Decision.REJECT and "internal_error" in fired(r)


def test_invalid_policy_file_is_refused(tmp_path):
    p = tmp_path / "bad.yaml"
    p.write_text("rules:\n  - id: x\n    tool: '*'\n    when:\n      - {field: a, op: nope, value: 1}\n"
                 "    effect: REJECT\n    reason: r\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_policies(p)