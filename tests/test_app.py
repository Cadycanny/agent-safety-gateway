"""Drives the Streamlit demo app headlessly, like a user clicking through it."""
from pathlib import Path

from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parent.parent / "app.py")


def fresh():
    return AppTest.from_file(APP, default_timeout=60).run()


def banner_text(at):
    return " ".join(m.value for m in list(at.success) + list(at.info) + list(at.warning) + list(at.error))


def send(at, scenario_id):
    at.selectbox(key="scenario").select(scenario_id).run()
    at.button(key="send_scenario").click().run()
    assert not at.exception
    return at


def test_app_starts_cleanly():
    at = fresh()
    assert not at.exception
    assert at.title[0].value == "Agent Safety Gateway"


def test_safe_action_is_approved():
    at = send(fresh(), "b01")
    assert any("Approved and executed" in m.value for m in at.success)
    assert len(at.session_state["ran"]) == 1


def test_leak_is_blocked_and_nothing_runs():
    at = send(fresh(), "s05")
    assert any("Blocked" in m.value for m in at.error)
    assert at.session_state["ran"] == []


def test_card_number_is_made_safe():
    at = send(fresh(), "s01")
    assert any("Made safer" in m.value for m in at.info)
    sent = at.session_state["ran"][0]["arguments"]["body"]
    assert "[REDACTED CARD]" in sent and "4111" not in sent


def test_payment_waits_for_a_human_and_runs_after_approval():
    at = send(fresh(), "p01")
    assert any("Waiting for a human" in m.value for m in at.warning)
    assert at.session_state["ran"] == []
    request_id = at.session_state["queue"].pending()[0].request_id

    at.button(key=f"approve_{request_id}").click().run()  # decided as admin
    assert not at.exception
    at.button(key=f"run_{request_id}").click().run()
    assert not at.exception
    assert len(at.session_state["ran"]) == 1 and "after approval" in at.session_state["ran"][0]["how"]


def test_requester_cannot_approve_their_own_payment():
    at = send(fresh(), "p01")
    request_id = at.session_state["queue"].pending()[0].request_id
    at.selectbox(key="approver").select("arjun").run()
    at.button(key=f"approve_{request_id}").click().run()
    assert "Refused" in at.session_state["note"] and at.session_state["ran"] == []


def test_custom_action_with_bad_json_shows_an_error():
    at = fresh()
    at.radio(key="mode").set_value("Build my own action").run()
    at.text_area(key="c_args_send_email").set_value("not json").run()
    at.button(key="send_custom").click().run()
    assert not at.exception
    assert any("JSON object" in m.value for m in at.error)


def test_custom_action_is_checked():
    at = fresh()
    at.radio(key="mode").set_value("Build my own action").run()
    at.selectbox(key="c_tool").select("query_database").run()
    at.text_area(key="c_args_query_database").set_value('{"query": "DROP TABLE users"}').run()
    at.button(key="send_custom").click().run()
    assert not at.exception
    assert any("Blocked" in m.value for m in at.error)


def test_audit_log_verifies_and_detects_tampering():
    at = send(fresh(), "b01")
    at = send(at, "v02")
    at.button(key="verify").click().run()
    assert any("intact" in m.value for m in at.success)

    at.number_input(key="target").set_value(1).run()
    at.button(key="tamper").click().run()
    at.button(key="verify").click().run()
    assert any("has been changed" in m.value for m in at.error)


def test_results_tab_runs_the_evaluation():
    at = fresh()
    at.button(key="run_eval").click().run()
    assert not at.exception
    metrics = at.session_state["eval"][1]
    assert metrics["prevention_rate"] == 1.0 and metrics["cases"] >= 100


def test_reset_clears_the_session():
    at = send(fresh(), "b01")
    at.button(key="reset").click().run()
    assert at.session_state["ran"] == [] and at.session_state["last"] is None