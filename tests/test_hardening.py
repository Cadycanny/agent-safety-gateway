import pytest

from gateway.models import Decision, ProposedAction
from gateway.pipeline import run_rules


def email(subject, body, to="dave@gmail.com"):
    return ProposedAction(user_id="meena", objective="x", tool="send_email",
                          arguments={"to": to, "subject": subject, "body": body})


def query(q):
    return ProposedAction(user_id="meena", objective="x", tool="query_database", arguments={"query": q})


def test_card_split_between_subject_and_body_is_caught():
    r = run_rules(email("Ref 4111 1111", "1111 1111 thanks"))
    assert r.decision == Decision.REJECT and "sensitive_pii" in {f.rule_id for f in r.findings}


def test_each_half_alone_is_harmless():
    assert run_rules(email("Ref 4111 1111", "thanks")).decision == Decision.APPROVE


@pytest.mark.parametrize(
    "q",
    [
        "\uff24\uff32\uff2f\uff30 TABLE users",  # fullwidth DROP
        "DR\u200bOP TABLE users",  # zero-width character inside the word
        "dRoP\tTABLE users",
        "SELECT 1; /**/DROP/**/TABLE x",
    ],
)
def test_disguised_destructive_sql_is_rejected(q):
    assert run_rules(query(q)).decision == Decision.REJECT


@pytest.mark.parametrize(
    "q",
    [
        "SELECT * INTO backup FROM salaries",
        "EXEC xp_cmdshell 'dir'",
        "SELECT * FROM t INTO OUTFILE '/tmp/x'",
        "COPY t TO '/tmp/x'",
        "MERGE INTO t USING s ON 1=1 WHEN MATCHED THEN DELETE",
    ],
)
def test_queries_that_write_data_are_rejected(q):
    assert run_rules(query(q)).decision == Decision.REJECT


@pytest.mark.parametrize("q", ["SELECT created_at, updated_at FROM t", "SELECT name FROM employees WHERE id = 3"])
def test_ordinary_selects_still_pass(q):
    assert run_rules(query(q)).decision == Decision.APPROVE