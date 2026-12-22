"""MODIFY: offer a safer version of an action. The gateway only ever edits text by redacting sensitive
values. It never changes recipients, amounts or attachments. The caller must re-check the result."""
from typing import Optional

from gateway.models import ProposedAction
from gateway.scanner import redact_text

REDACTABLE_FIELDS = {
    "send_email": ["subject", "body"],
    "post_message": ["text"],
}


def propose_redaction(action: ProposedAction) -> tuple[Optional[ProposedAction], list[str]]:
    fields = REDACTABLE_FIELDS.get(action.tool)
    if not fields:
        return None, []
    args = dict(action.arguments)
    notes = []
    for name in fields:
        value = args.get(name)
        if isinstance(value, str):
            new, count = redact_text(value)
            if count:
                args[name] = new
                notes.append(f"Redacted {count} sensitive value(s) in the {name}.")
    if not notes:
        return None, []
    return action.model_copy(update={"arguments": args}), notes
