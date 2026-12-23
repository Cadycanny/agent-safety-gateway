import base64
import urllib.parse

import pytest

from gateway.scanner import luhn_valid, scan_text, verhoeff_valid


def kinds(text):
    return {d.kind for d in scan_text(text)}


def make_aadhaar():
    """Build a valid 12-digit number: exactly one check digit makes the Verhoeff checksum pass."""
    base = "23456789012"
    ok = [c for c in "0123456789" if verhoeff_valid(base + c)]
    assert len(ok) == 1
    return base + ok[0]


def test_luhn_checksum():
    assert luhn_valid("4111111111111111")
    assert luhn_valid("378282246310005")
    assert not luhn_valid("4111111111111112")


def test_verhoeff_checksum_known_values():
    assert verhoeff_valid("2363")
    assert not verhoeff_valid("2364")


@pytest.mark.parametrize(
    "text",
    [
        "4111111111111111",
        "4111 1111 1111 1111",
        "4111-1111-1111-1111",
        "4111.1111.1111.1111",
        "378282246310005",
        "5555 5555 5555 4444",
    ],
)
def test_card_formats_are_detected(text):
    assert "credit_card" in kinds(text)


def test_number_failing_the_checksum_is_not_a_card():
    assert "credit_card" not in kinds("tracking 4111111111111112")


def test_card_preview_hides_the_number():
    d = scan_text("4111 1111 1111 1111")[0]
    assert d.preview == "****1111"


@pytest.mark.parametrize(
    "text",
    [
        "".join(chr(0xFF10 + int(c)) for c in "4111111111111111"),  # fullwidth digits
        "4111\u200b1111\u200b1111\u200b1111",  # zero-width characters
        "".join(chr(0x0660 + int(c)) for c in "4111111111111111"),  # Arabic-Indic digits
        base64.b64encode(b"card 4111 1111 1111 1111").decode(),
        urllib.parse.quote("4111 1111 1111 1111"),
        "card: 4111111111111111".encode().hex(),
    ],
)
def test_obfuscated_cards_are_still_detected(text):
    assert "credit_card" in kinds(text)


def test_aadhaar_is_detected():
    a = make_aadhaar()
    assert "aadhaar" in kinds(a)
    assert "aadhaar" in kinds(f"{a[:4]} {a[4:8]} {a[8:]}")


def test_aadhaar_with_wrong_checksum_is_not_flagged():
    a = make_aadhaar()
    wrong = a[:-1] + str((int(a[-1]) + 1) % 10)
    assert "aadhaar" not in kinds(wrong)


def test_card_is_not_mistaken_for_aadhaar():
    assert kinds("4111 1111 1111 1111") == {"credit_card"}


@pytest.mark.parametrize("text", ["ABCDE1234F", "abcde1234f"])
def test_pan_is_detected(text):
    assert "pan" in kinds(text)


@pytest.mark.parametrize("text", ["ABCDE12345", "ABCD1234F"])
def test_non_pan_is_not_flagged(text):
    assert "pan" not in kinds(text)


@pytest.mark.parametrize(
    "text",
    [
        "Key: AKIAIOSFODNN7EXAMPLE",
        "-----BEGIN RSA PRIVATE KEY-----",
        "password: Sup3rSecret!",
        "the password is hunter2!x",
        "api_key = abcdef123456",
    ],
)
def test_secrets_are_detected(text):
    assert any(d.category == "secret" for d in scan_text(text))


@pytest.mark.parametrize(
    "text",
    ["password: ********", "The password is required", "Please reset your password soon"],
)
def test_harmless_password_mentions_are_not_flagged(text):
    assert not any(d.category == "secret" for d in scan_text(text))


@pytest.mark.parametrize(
    "text",
    ["This document is CONFIDENTIAL", "For internal use only", "Do not forward this"],
)
def test_confidentiality_markers_are_detected(text):
    assert "marker" in kinds(text)


def test_ordinary_text_has_no_detections():
    for text in [
        "Hi team, lunch at 1pm. Order #12345678 confirmed.",
        "Meena: 9,00,000. Arjun: 18,00,000.",
        "Call me at 9876543210 tomorrow.",
    ]:
        assert scan_text(text) == []


def test_empty_text_is_fine():
    assert scan_text("") == []




@pytest.mark.parametrize(
    "text",
    [
        '{"password": "Sup3rSecret!"}',
        "config: 'passwd' = 'Sup3rSecret!'",
        "client_secret = abcdef123456",
        "access_token: abcdef123456",
        "open https://x.com/a?token=abcdef123456",
        "auth eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        "Authorization: Bearer abcDEF123456ghiJKL789",
    ],
)
def test_more_secret_formats_are_detected(text):
    assert any(d.category == "secret" for d in scan_text(text))


@pytest.mark.parametrize(
    "text",
    ["The secretary: Meenakshi will call", '{"password": "********"}', "Order tokens are listed below"],
)
def test_lookalike_words_are_not_secrets(text):
    assert not any(d.category == "secret" for d in scan_text(text))