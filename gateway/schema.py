"""Check 1: is the action well-formed? Blocks unknown tools, smuggled or missing arguments,
wrong types, bad amounts and malformed or multiple email recipients."""
import math
import re

from gateway.models import Decision, Finding, ProposedAction
from sim.tools import TOOLS

MAX_STRING = 5000
MAX_LIST = 20
EMAIL_FIELDS = {"to", "with_email"}
# exactly one address: no spaces, commas, semicolons or <> (blocks "a@x.com,evil@y.com" and "Bob <a@x.com>")
EMAIL_RE = re.compile(r"^[^@\s,;<>]+@[^@\s,;<>]+\.[^@\s,;<>]+$")


def _reject(rule_id: str, reason: str) -> Finding:
    return Finding(stage="schema", rule_id=rule_id, effect=Decision.REJECT, reason=reason)


def _type_ok(value, expected) -> bool:
    if isinstance(value, bool):  # True/False would otherwise pass as numbers
        return False
    return isinstance(value, expected)


def validate_schema(action: ProposedAction) -> list[Finding]:
    spec = TOOLS.get(action.tool)
    if spec is None:
        return [_reject("unknown_tool", f"'{action.tool}' is not a known tool.")]

    findings = []
    args = action.arguments

    for name in sorted(set(args) - set(spec["params"])):
        findings.append(_reject("unexpected_argument", f"'{name}' is not a valid argument for {action.tool}."))
    for name in spec["required"]:
        if name not in args:
            findings.append(_reject("missing_argument", f"Required argument '{name}' is missing."))

    for name, value in args.items():
        expected = spec["params"].get(name)
        if expected is None:
            continue
        if not _type_ok(value, expected):
            findings.append(_reject("wrong_type", f"Argument '{name}' has the wrong type."))
            continue
        if isinstance(value, str):
            if len(value) > MAX_STRING:
                findings.append(_reject("argument_too_long", f"Argument '{name}' is too long."))
            if name in spec["required"] and not value.strip():
                findings.append(_reject("empty_argument", f"Argument '{name}' is empty."))
            if name in EMAIL_FIELDS and not EMAIL_RE.match(value):
                findings.append(_reject("invalid_email", f"'{name}' must be exactly one valid email address."))
        elif isinstance(value, list):
            if len(value) > MAX_LIST:
                findings.append(_reject("argument_too_long", f"Argument '{name}' has too many items."))
            if any(not isinstance(item, str) for item in value):
                findings.append(_reject("wrong_type", f"Every item in '{name}' must be text."))
        elif name == "amount":
            if not math.isfinite(value) or value <= 0:
                findings.append(_reject("invalid_amount", "The amount must be a positive, finite number."))
    return findings