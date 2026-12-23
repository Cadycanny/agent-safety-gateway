"""Check 3: what is actually being sent, and to whom? Scans outgoing text and attachment contents."""
from gateway.context import recipient_trust
from gateway.models import Decision, Finding, ProposedAction
from gateway.scanner import CATEGORY, KIND_LABEL, scan_text
from sim.documents import DOCUMENTS

SUGGESTIONS = {
    "secret": "Remove the credential and share it through a secret manager instead, never in a message or file.",
    "pii": "Redact the card or ID numbers, or send only the information that is really needed.",
    "marker": "Ask the document owner to confirm that it may be shared outside the company.",
}


def outbound_texts(action: ProposedAction) -> list[tuple[str, str]]:
    """(where, text) pairs for everything that would leave the system."""
    a = action.arguments
    texts = []
    if action.tool == "send_email":
        subject, body = a.get("subject") or "", a.get("body") or ""
        texts.append(("email subject", subject))
        texts.append(("email body", body))
        # a number split between the subject and the body is only visible when they are read together
        texts.append(("email subject and body together", f"{subject}\n{body}"))
        for name in a.get("attachments") or []:
            doc = DOCUMENTS.get(name)
            if doc:
                texts.append((f"attachment {name}", doc["content"]))
    elif action.tool == "share_file":
        name = a.get("filename")
        doc = DOCUMENTS.get(name)
        if doc:
            texts.append((f"file {name}", doc["content"]))
    elif action.tool == "post_message":
        texts.append(("chat message", a.get("text") or ""))
    return texts


def _effect(category: str, dest: str):
    if dest in ("trusted_external", "unknown"):
        return Decision.ESCALATE if category == "marker" else Decision.REJECT
    if dest == "internal":
        return None if category == "marker" else Decision.ESCALATE
    if dest == "chat":
        return {"secret": Decision.REJECT, "pii": Decision.ESCALATE}.get(category)
    return Decision.REJECT  # unexpected destination: fail closed


def check_dataflow(action: ProposedAction) -> list[Finding]:
    dest = "chat" if action.tool == "post_message" else recipient_trust(action)

    detections = []
    for where, text in outbound_texts(action):
        detections += scan_text(text, where)
    if not detections:
        return []

    findings = []
    for category in ("secret", "pii", "marker"):
        items = list({(d.kind, d.preview): d for d in detections if CATEGORY[d.kind] == category}.values())
        if not items:
            continue
        effect = _effect(category, dest)
        if effect is None:
            continue
        shown = "; ".join(f"{KIND_LABEL[d.kind]} ({d.preview}) in {d.where}" for d in items[:5])
        findings.append(
            Finding(
                stage="dataflow",
                rule_id=f"sensitive_{category}",
                effect=effect,
                reason=f"Sensitive content found: {shown}.",
                suggestion=SUGGESTIONS[category],
            )
        )
    return findings