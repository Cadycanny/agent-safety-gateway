"""Tests for newly added hardening and UI helper APIs."""
import pytest

from gateway.approvals import ApprovalQueue
from gateway.audit import AuditLog, safe_args
from gateway.models import Decision, Finding, ProposedAction
from gateway.policy import load_policies, parse_policies_yaml


def test_safe_args_masks_nested_lists_and_dicts():
    args = {
        "to": "dave@gmail.com",
        "meta": {"note": "card 4111 1111 1111 1111"},
        "items": ["safe", "key AKIAIOSFODNN7EXAMPLE"],
    }
    cleaned = safe_args(args)
    assert "4111" not in cleaned["meta"]["note"]
    assert "[REDACTED CARD]" in cleaned["meta"]["note"]
    assert "AKIAIOSFODNN7EXAMPLE" not in cleaned["items"][1]
    assert "[REDACTED KEY]" in cleaned["items"][1]
    assert cleaned["items"][0] == "safe"


def test_audit_verify_chain_and_tamper_in_memory():
    log = AuditLog(path=None)
    log.append({"event": "a"})
    log.append({"event": "b"})
    chain = log.verify_chain()
    assert len(chain) == 2 and all(link["ok"] for link in chain)

    log.tamper_in_memory(1)
    chain_after = log.verify_chain()
    assert chain_after[0]["ok"] is False and "hash tampered" in chain_after[0]["issues"]
    assert chain_after[1]["ok"] is True


def test_approval_queue_all_requests_tracks_risk():
    class _Risk:
        class _Level:
            value = "HIGH"

        level = _Level()
        score = 7

    class _Verdict:
        decision = Decision.ESCALATE
        findings = [Finding(stage="policy", rule_id="payment_over_limit", effect=Decision.ESCALATE, reason="Over limit")]
        risk = _Risk()

    q = ApprovalQueue()
    action = ProposedAction(user_id="arjun", objective="pay", tool="transfer_money",
                            arguments={"to_account": "ACC-1", "amount": 60000})
    req = q.submit(action, _Verdict())
    all_reqs = q.all_requests()
    assert len(all_reqs) == 1
    assert all_reqs[0].request_id == req.request_id
    assert all_reqs[0].risk_level == "HIGH" and all_reqs[0].risk_score == 7


def test_parse_policies_yaml_accepts_valid_and_rejects_bad():
    valid = """
rules:
  - id: block_huge
    tool: transfer_money
    when:
      - field: arguments.amount
        op: gt
        value: 1000
    effect: REJECT
    reason: Too high
"""
    parsed = parse_policies_yaml(valid)
    assert len(parsed) == 1 and parsed[0]["id"] == "block_huge"

    # Non-numeric gt value should fail strict validation
    bad_num = valid.replace("1000", '"abc"')
    with pytest.raises(ValueError, match="non-numeric"):
        parse_policies_yaml(bad_num)

    # Duplicate IDs should fail
    dup = valid + "\n  - id: block_huge\n    tool: '*'\n    when: [{field: tool, op: eq, value: x}]\n    effect: REJECT\n    reason: dup\n"
    with pytest.raises(ValueError, match="Duplicate"):
        parse_policies_yaml(dup)

    # Invalid regex should fail
    bad_re = """
rules:
  - id: bad_rx
    tool: post_message
    when: [{field: arguments.text, op: matches, value: "[unclosed"}]
    effect: REJECT
    reason: Bad regex
"""
    with pytest.raises(ValueError, match="invalid regex"):
        parse_policies_yaml(bad_re)

    # Default policies file passes strict parser too
    with open("policies/default_policies.yaml", encoding="utf-8") as f:
        assert len(parse_policies_yaml(f.read())) == len(load_policies())
