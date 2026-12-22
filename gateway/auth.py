"""Check 2: is this user allowed to do this? Role permissions plus document access by label."""
from gateway.context import LABEL_RANK, referenced_files
from gateway.models import Decision, Finding, ProposedAction
from sim.documents import DOCUMENTS
from sim.users import ROLE_PERMISSIONS, USERS

# The most sensitive label each role may access
ROLE_MAX_LABEL = {
    "intern": "Public",
    "employee": "Internal",
    "manager": "Confidential",
    "admin": "Confidential",
}


def _reject(rule_id: str, reason: str) -> Finding:
    return Finding(stage="authorization", rule_id=rule_id, effect=Decision.REJECT, reason=reason)


def authorize(action: ProposedAction) -> list[Finding]:
    user = USERS.get(action.user_id)
    if user is None:
        return [_reject("unknown_user", f"'{action.user_id}' is not a known user.")]

    role = user["role"]
    a_role = ("an " if role[0] in "aeiou" else "a ") + role  # "an intern", "a manager"
    findings = []

    if action.tool not in ROLE_PERMISSIONS.get(role, []):
        findings.append(_reject("tool_not_permitted", f"{a_role.capitalize()} is not allowed to use {action.tool}."))

    allowed_rank = LABEL_RANK[ROLE_MAX_LABEL.get(role, "Public")]
    for filename in referenced_files(action):
        doc = DOCUMENTS.get(filename)
        if doc is None:  # unknown file: fail closed
            findings.append(_reject("unknown_resource", f"'{filename}' is not a known document."))
        elif LABEL_RANK[doc["label"]] > allowed_rank:
            findings.append(
                _reject("label_not_permitted", f"{a_role.capitalize()} cannot access {doc['label']} documents ('{filename}').")
            )
    return findings
