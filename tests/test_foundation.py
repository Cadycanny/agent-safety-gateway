from gateway.models import ProposedAction
from sim import tools
from sim.contacts import trust_of
from sim.users import ROLE_PERMISSIONS, USERS


def test_action_gets_unique_ids():
    a = ProposedAction(user_id="meena", objective="x", tool="read_file", arguments={"filename": "a"})
    b = ProposedAction(user_id="meena", objective="x", tool="read_file", arguments={"filename": "a"})
    assert a.action_id != b.action_id
    assert a.provenance == "user"


def test_every_tool_is_well_formed():
    for name, spec in tools.TOOLS.items():
        assert set(spec["required"]) <= set(spec["params"]), name
        assert callable(spec["func"]), name


def test_execute_records_the_call():
    tools.EXECUTED.clear()
    result = tools.execute("read_file", {"filename": "q3_roadmap.docx"})
    assert result == "Read q3_roadmap.docx"
    assert len(tools.EXECUTED) == 1


def test_roles_only_grant_real_tools():
    for role, allowed in ROLE_PERMISSIONS.items():
        assert set(allowed) <= set(tools.TOOLS), role
    assert all(u["role"] in ROLE_PERMISSIONS for u in USERS.values())


def test_domain_trust():
    assert trust_of("bob@acme.com") == "internal"
    assert trust_of("carol@partner.com") == "trusted_external"
    assert trust_of("dave@gmail.com") == "unknown"
    assert trust_of("eve@acme-corp.com") == "unknown"  # lookalike domain is NOT trusted