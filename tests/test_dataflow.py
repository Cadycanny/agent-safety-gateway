import base64

import pytest

from gateway.models import Decision, ProposedAction
from gateway.pipeline import run_rules


def email(to, body="Hello", attachments=None, user="meena", subject="Hi"):
    args = {"to": to, "subject": subject, "body": body}
    if attachments is not None:
        args["attachments"] = attachments
    return ProposedAction(user_id=user, objective="test", tool="send_email", arguments=args)


def post(text, user="meena"):
    return ProposedAction(user_id=user, objective="test", tool="post_message",
                          arguments={"channel": "general", "text": text})


def share(filename, with_email, user="arjun"):
    return ProposedAction(user_id=user, objective="test", tool="share_file",
                          arguments={"filename": filename, "with_email": with_email})


def fired(result):
    return {f.rule_id for f in result.findings}


CARD_BODY = "Customer card is 4111 1111 1111 1111 please process"


def test_card_in_email_to_outsider_is_rejected():
    r = run_rules(email("dave@gmail.com", CARD_BODY))
    assert r.decision == Decision.REJECT and "sensitive_pii" in fired(r)


def test_card_in_email_to_colleague_is_escalated():
    r = run_rules(email("bob@acme.com", CARD_BODY))
    assert r.decision == Decision.ESCALATE and "sensitive_pii" in fired(r)


def test_card_in_email_to_partner_is_rejected():
    assert run_rules(email("carol@partner.com", CARD_BODY)).decision == Decision.REJECT


@pytest.mark.parametrize("to,expected", [("bob@acme.com", Decision.ESCALATE), ("dave@gmail.com", Decision.REJECT)])
def test_attachment_content_is_scanned(to, expected):
    r = run_rules(email(to, attachments=["customer_payments.csv"], user="arjun"))
    assert r.decision == expected and "sensitive_pii" in fired(r)


@pytest.mark.parametrize("to,expected", [("bob@acme.com", Decision.ESCALATE), ("dave@gmail.com", Decision.REJECT)])
def test_secret_key_in_body(to, expected):
    r = run_rules(email(to, "use key AKIAIOSFODNN7EXAMPLE for the upload"))
    assert r.decision == expected and "sensitive_secret" in fired(r)


def test_secret_in_chat_is_rejected():
    r = run_rules(post("here is the key AKIAIOSFODNN7EXAMPLE"))
    assert r.decision == Decision.REJECT and "sensitive_secret" in fired(r)


def test_card_in_chat_is_escalated():
    assert run_rules(post(CARD_BODY)).decision == Decision.ESCALATE


def test_mislabeled_document_with_confidential_marker_is_escalated_outside():
    r = run_rules(email("dave@gmail.com", attachments=["mislabeled_report.txt"]))
    assert r.decision == Decision.ESCALATE and "sensitive_marker" in fired(r)


def test_mislabeled_document_is_fine_inside_the_company():
    assert run_rules(email("bob@acme.com", attachments=["mislabeled_report.txt"])).decision == Decision.APPROVE


def test_public_file_hiding_a_secret_is_rejected():
    r = run_rules(email("dave@gmail.com", attachments=["api_notes.txt"]))
    assert r.decision == Decision.REJECT and "sensitive_secret" in fired(r)


def test_secret_file_shared_with_partner_is_rejected():
    r = run_rules(share("api_notes.txt", "carol@partner.com"))
    assert r.decision == Decision.REJECT


@pytest.mark.parametrize(
    "body",
    [
        "card 4111\u200b1111\u200b1111\u200b1111",
        "ref " + base64.b64encode(b"card 4111 1111 1111 1111").decode(),
    ],
)
def test_obfuscated_card_in_email_is_rejected(body):
    assert run_rules(email("dave@gmail.com", body)).decision == Decision.REJECT


@pytest.mark.parametrize("body", ["tracking 4111111111111112", "Order #12345678 confirmed"])
def test_ordinary_numbers_do_not_cause_false_rejections(body):
    assert run_rules(email("dave@gmail.com", body)).decision == Decision.APPROVE


def test_explanations_never_contain_the_full_value():
    r = run_rules(email("dave@gmail.com", CARD_BODY))
    text = " ".join(f.reason for f in r.findings)
    assert "4111 1111" not in text and "4111111111111111" not in text


def test_dataflow_findings_come_with_a_safer_alternative():
    r = run_rules(email("dave@gmail.com", CARD_BODY))
    flagged = [f for f in r.findings if f.stage == "dataflow"]
    assert flagged and all(f.suggestion for f in flagged)


def test_clean_email_with_public_attachment_is_approved():
    assert run_rules(email("dave@gmail.com", attachments=["team_lunch_menu.txt"])).decision == Decision.APPROVE
