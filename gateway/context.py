"""Helpers that pull useful facts out of a proposed action (files, recipient, labels)."""
from gateway.models import ProposedAction
from gateway.scanner import normalize
from sim.contacts import trust_of
from sim.documents import DOCUMENTS
from sim.users import USERS

LABEL_RANK = {"Public": 0, "Internal": 1, "Confidential": 2}


def referenced_files(action: ProposedAction) -> list[str]:
    a = action.arguments
    if action.tool in ("read_file", "share_file"):
        f = a.get("filename")
        return [f] if isinstance(f, str) else []
    if action.tool == "send_email":
        att = a.get("attachments") or []
        return [f for f in att if isinstance(f, str)]
    return []


def recipient(action: ProposedAction):
    a = action.arguments
    if action.tool == "send_email":
        return a.get("to")
    if action.tool == "share_file":
        return a.get("with_email")
    return None


def recipient_trust(action: ProposedAction) -> str:
    r = recipient(action)
    return trust_of(r) if isinstance(r, str) else "none"


def max_label(action: ProposedAction) -> str:
    """The most sensitive label among the files involved, or 'None'."""
    best = None
    for f in referenced_files(action):
        doc = DOCUMENTS.get(f)
        if doc and (best is None or LABEL_RANK[doc["label"]] > LABEL_RANK[best]):
            best = doc["label"]
    return best or "None"


def user_role(action: ProposedAction) -> str:
    return USERS.get(action.user_id, {}).get("role", "unknown")


def build_context(action: ProposedAction) -> dict:
    """The facts a policy rule is allowed to look at."""
    ctx = {
        "tool": action.tool,
        "user.role": user_role(action),
        "recipient_trust": recipient_trust(action),
        "max_label": max_label(action),
        "provenance": action.provenance,
    }
    for k, v in action.arguments.items():
        # text is normalized (fullwidth letters, zero-width characters) so look-alike text cannot dodge a rule
        ctx[f"arguments.{k}"] = normalize(v) if isinstance(v, str) else v
    return ctx
    