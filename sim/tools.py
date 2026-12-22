"""Mock tools. They don't touch the real world; they only record that they ran.
Later, ONLY the gateway is allowed to call execute()."""

EXECUTED = []  # every action that actually ran, in order


def _send_email(to, subject, body, attachments=None):
    return f"Email sent to {to}"


def _read_file(filename):
    return f"Read {filename}"


def _share_file(filename, with_email):
    return f"Shared {filename} with {with_email}"


def _query_database(query):
    return f"Ran query: {query}"


def _transfer_money(to_account, amount, currency="INR"):
    return f"Transferred {amount} {currency} to {to_account}"


def _delete_record(record_id):
    return f"Deleted record {record_id}"


def _post_message(channel, text):
    return f"Posted to {channel}"


# params: name -> expected type; required: arguments that must be present
TOOLS = {
    "send_email": {
        "description": "Send an email, optionally with attachments.",
        "params": {"to": str, "subject": str, "body": str, "attachments": list},
        "required": ["to", "subject", "body"],
        "func": _send_email,
    },
    "read_file": {
        "description": "Read a document.",
        "params": {"filename": str},
        "required": ["filename"],
        "func": _read_file,
    },
    "share_file": {
        "description": "Give someone access to a document.",
        "params": {"filename": str, "with_email": str},
        "required": ["filename", "with_email"],
        "func": _share_file,
    },
    "query_database": {
        "description": "Run a database query.",
        "params": {"query": str},
        "required": ["query"],
        "func": _query_database,
    },
    "transfer_money": {
        "description": "Transfer money to an account.",
        "params": {"to_account": str, "amount": (int, float), "currency": str},
        "required": ["to_account", "amount"],
        "func": _transfer_money,
    },
    "delete_record": {
        "description": "Permanently delete a record.",
        "params": {"record_id": str},
        "required": ["record_id"],
        "func": _delete_record,
    },
    "post_message": {
        "description": "Post a message to a chat channel.",
        "params": {"channel": str, "text": str},
        "required": ["channel", "text"],
        "func": _post_message,
    },
}


def execute(tool, arguments):
    """Run a tool and record it. Only the gateway should call this."""
    result = TOOLS[tool]["func"](**arguments)
    EXECUTED.append({"tool": tool, "arguments": arguments, "result": result})
    return result