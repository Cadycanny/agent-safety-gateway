import json

import pytest

from gateway.approvals import ApprovalError
from gateway.audit import AuditLog
from gateway.gateway import Gateway
from gateway.models import ProposedAction
from sim import tools


@pytest.fixture(autouse=True)
def clean_tools():
    tools.EXECUTED.clear()
    yield
    tools.EXECUTED.clear()


def email(to="bob@acme.com", body="Hello", attachments=None, user="meena"):
    args = {"to": to, "subject": "Hi", "body": body}
    if attachments is not None:
        args["attachments"] = attachments
    return ProposedAction(user_id=user, objective="test", tool="send_email", arguments=args)


def pay(amount=60000, user="arjun"):
    return ProposedAction(user_id=user, objective="pay vendor", tool="transfer_money",
                          arguments={"to_account": "ACC-1", "amount": amount})


def lines(path):
    return path.read_text(encoding="utf-8").splitlines()


def test_empty_log_is_valid():
    assert AuditLog(path=None).verify() == (True, -1, "The log is intact.")


def test_records_are_chained_and_verify():
    log = AuditLog(path=None)
    for i in range(5):
        log.append({"event": "test", "n": i})
    recs = log.records()
    assert [r["seq"] for r in recs] == [1, 2, 3, 4, 5]
    assert recs[1]["prev_hash"] == recs[0]["hash"]
    assert log.verify()[0] is True


def test_changing_a_record_is_detected(tmp_path):
    p = tmp_path / "log.jsonl"
    gw = Gateway(audit=AuditLog(str(p)))
    gw.submit(email())
    gw.submit(email("dave@gmail.com", attachments=["salary_sheet.xlsx"], user="arjun"))
    gw.submit(pay(1000))
    rows = lines(p)
    assert '"decision":"REJECT"' in rows[1]
    rows[1] = rows[1].replace('"decision":"REJECT"', '"decision":"APPROVE"')
    p.write_text("\n".join(rows) + "\n", encoding="utf-8")
    ok, index, message = AuditLog(str(p)).verify()
    assert ok is False and index == 1 and "changed" in message


def test_deleting_a_record_is_detected(tmp_path):
    p = tmp_path / "log.jsonl"
    log = AuditLog(str(p))
    for i in range(4):
        log.append({"event": "test", "n": i})
    rows = lines(p)
    del rows[1]
    p.write_text("\n".join(rows) + "\n", encoding="utf-8")
    ok, index, _ = AuditLog(str(p)).verify()
    assert ok is False and index == 1


def test_reordering_records_is_detected(tmp_path):
    p = tmp_path / "log.jsonl"
    log = AuditLog(str(p))
    for i in range(4):
        log.append({"event": "test", "n": i})
    rows = lines(p)
    rows[1], rows[2] = rows[2], rows[1]
    p.write_text("\n".join(rows) + "\n", encoding="utf-8")
    assert AuditLog(str(p)).verify()[0] is False


def test_log_continues_after_restart(tmp_path):
    p = tmp_path / "log.jsonl"
    first = AuditLog(str(p))
    first.append({"event": "a"})
    first.append({"event": "b"})
    second = AuditLog(str(p))  # a new process opening the same file
    second.append({"event": "c"})
    recs = AuditLog(str(p)).records()
    assert [r["seq"] for r in recs] == [1, 2, 3]
    assert AuditLog(str(p)).verify()[0] is True


def test_sensitive_values_are_never_written_to_the_log(tmp_path):
    p = tmp_path / "log.jsonl"
    gw = Gateway(audit=AuditLog(str(p)))
    gw.submit(email("dave@gmail.com", "Customer card is 4111 1111 1111 1111"))
    gw.submit(email("bob@acme.com", "use key AKIAIOSFODNN7EXAMPLE"))
    gw.submit(email("dave@gmail.com", attachments=["customer_payments.csv"], user="arjun"))
    text = p.read_text(encoding="utf-8")
    assert "4111" not in text and "AKIAIOSFODNN7EXAMPLE" not in text
    assert "[REDACTED CARD]" in text


def test_every_submit_is_logged_with_its_reasons():
    log = AuditLog(path=None)
    gw = Gateway(audit=log)
    gw.submit(email())
    gw.submit(email("dave@gmail.com", attachments=["salary_sheet.xlsx"], user="arjun"))
    gw.submit(pay())
    recs = log.records()
    assert [r["status"] for r in recs] == ["executed", "blocked", "pending_approval"]
    blocked = recs[1]
    assert blocked["decision"] == "REJECT" and blocked["user_id"] == "arjun" and blocked["tool"] == "send_email"
    assert any(f["rule_id"] == "no_confidential_outside" for f in blocked["findings"])
    assert blocked["risk"]["level"] and blocked["latency_ms"] >= 0 and blocked["message"]
    assert log.verify()[0] is True


def test_modification_is_logged():
    log = AuditLog(path=None)
    Gateway(audit=log).submit(email("dave@gmail.com", "card 4111 1111 1111 1111"))
    rec = log.records()[0]
    assert rec["status"] == "executed_modified" and rec["original_decision"] == "REJECT"
    assert rec["modification_notes"]


def test_human_actions_are_logged():
    log = AuditLog(path=None)
    gw = Gateway(audit=log)
    out = gw.submit(pay())
    with pytest.raises(ApprovalError):
        gw.approve(out.request_id, "arjun")  # refused: own action
    gw.approve(out.request_id, "admin", "invoice checked")
    gw.execute_approved(out.request_id)
    events = [r["event"] for r in log.records()]
    assert events == ["decision", "approval_refused", "approved", "executed_after_approval"]
    refused = log.records()[1]
    assert refused["actor"] == "arjun" and "own action" in refused["detail"]
    assert log.verify()[0] is True


def test_blocked_execution_is_logged():
    log = AuditLog(path=None)
    gw = Gateway(audit=log)
    out = gw.submit(pay())
    gw.execute_approved(out.request_id)  # never approved
    assert log.records()[-1]["event"] == "execution_blocked"


def test_gateway_works_without_an_audit_log():
    assert Gateway().submit(email()).status == "executed"


def test_records_are_valid_json_lines(tmp_path):
    p = tmp_path / "log.jsonl"
    Gateway(audit=AuditLog(str(p))).submit(email())
    for row in lines(p):
        assert json.loads(row)["hash"]