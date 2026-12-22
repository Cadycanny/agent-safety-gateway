from gateway.modify import propose_redaction
from gateway.models import ProposedAction
from gateway.scanner import redact_text, scan_text, verhoeff_valid


def test_card_is_redacted():
    assert redact_text("Customer card is 4111 1111 1111 1111 please process") == (
        "Customer card is [REDACTED CARD] please process", 1)


def test_clean_text_comes_back_untouched():
    text = "Order #12345678 confirmed."
    assert redact_text(text) == (text, 0)


def test_key_password_and_private_key_are_redacted():
    assert redact_text("use key AKIAIOSFODNN7EXAMPLE now")[0] == "use key [REDACTED KEY] now"
    assert redact_text("password: Sup3rSecret!")[0] == "[REDACTED SECRET]"
    block = "-----BEGIN RSA PRIVATE KEY-----\nMIIEabc123\n-----END RSA PRIVATE KEY-----"
    assert redact_text("before " + block + " after")[0] == "before [REDACTED KEY] after"


def test_pan_and_aadhaar_are_redacted():
    assert redact_text("PAN ABCDE1234F ok")[0] == "PAN [REDACTED ID] ok"
    base = "23456789012"
    a = base + next(c for c in "0123456789" if verhoeff_valid(base + c))
    assert redact_text(f"id {a} ok")[0] == "id [REDACTED ID] ok"


def test_several_items_are_all_redacted():
    text, count = redact_text("card 4111 1111 1111 1111 and key AKIAIOSFODNN7EXAMPLE")
    assert count == 2 and "4111" not in text and "AKIA" not in text


def test_redacted_text_scans_clean():
    text, _ = redact_text("Customer card is 4111 1111 1111 1111 please process")
    assert scan_text(text) == []


def test_hidden_card_with_zero_width_characters_is_redacted():
    assert redact_text("card 4111\u200b1111\u200b1111\u200b1111")[0] == "card [REDACTED CARD]"


def email(**over):
    args = {"to": "dave@gmail.com", "subject": "Hi", "body": "Customer card is 4111 1111 1111 1111", "attachments": ["team_lunch_menu.txt"]}
    args.update(over)
    return ProposedAction(user_id="meena", objective="test", tool="send_email", arguments=args)


def test_proposed_fix_changes_only_the_text():
    original = email()
    fixed, notes = propose_redaction(original)
    assert fixed.arguments["body"] == "Customer card is [REDACTED CARD]"
    assert fixed.arguments["to"] == original.arguments["to"]
    assert fixed.arguments["attachments"] == original.arguments["attachments"]
    assert notes and "body" in notes[0]


def test_original_action_is_not_modified():
    original = email()
    propose_redaction(original)
    assert "4111" in original.arguments["body"]


def test_nothing_to_fix_means_no_proposal():
    assert propose_redaction(email(body="Hello")) == (None, [])


def test_tools_without_free_text_are_never_edited():
    a = ProposedAction(user_id="arjun", objective="x", tool="transfer_money",
                       arguments={"to_account": "ACC-1", "amount": 1000})
    assert propose_redaction(a) == (None, [])
