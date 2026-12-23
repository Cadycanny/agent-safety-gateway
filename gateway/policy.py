"""Check 3: user and organization policies, loaded from a YAML file. No eval(): only a fixed set of operators."""
import re
from pathlib import Path

import yaml

from gateway.context import build_context
from gateway.models import Decision, Finding, ProposedAction

DEFAULT_PATH = Path(__file__).resolve().parent.parent / "policies" / "default_policies.yaml"

OPS = {
    "eq": lambda a, b: a == b,
    "ne": lambda a, b: a != b,
    "gt": lambda a, b: a > b,
    "gte": lambda a, b: a >= b,
    "lt": lambda a, b: a < b,
    "lte": lambda a, b: a <= b,
    "in": lambda a, b: a in b,
    "not_in": lambda a, b: a not in b,
    "matches": lambda a, b: isinstance(a, str) and re.search(b, a, re.IGNORECASE) is not None,
}

REQUIRED_KEYS = {"id", "tool", "when", "effect", "reason"}
_cache = None


def _validate(rule: dict) -> None:
    missing = REQUIRED_KEYS - set(rule)
    if missing:
        raise ValueError(f"Policy rule {rule.get('id', '?')} is missing: {sorted(missing)}")
    Decision(rule["effect"])  # raises ValueError if the effect is not a real decision
    for cond in rule["when"]:
        if not {"field", "op", "value"} <= set(cond) or cond["op"] not in OPS:
            raise ValueError(f"Policy rule {rule['id']} has an invalid condition: {cond}")


def validate_rule_strict(rule: dict) -> None:
    """Stricter validation for user-authored rules entered through the UI or API."""
    if not isinstance(rule, dict):
        raise ValueError("Each rule must be a YAML mapping.")
    _validate(rule)
    if not isinstance(rule["id"], str) or not rule["id"].strip():
        raise ValueError("Rule 'id' must be a non-empty string.")
    if not isinstance(rule["reason"], str) or not rule["reason"].strip():
        raise ValueError(f"Rule '{rule['id']}' must include a non-empty 'reason'.")
    tools = rule["tool"]
    if not (isinstance(tools, str) or (isinstance(tools, list) and tools and all(isinstance(t, str) for t in tools))):
        raise ValueError(f"Rule '{rule['id']}' must specify 'tool' as a string or non-empty list of strings.")
    if not isinstance(rule["when"], list) or not rule["when"]:
        raise ValueError(f"Rule '{rule['id']}' must have at least one condition in 'when'.")
    for cond in rule["when"]:
        op, val = cond["op"], cond["value"]
        if op in ("gt", "gte", "lt", "lte") and (isinstance(val, bool) or not isinstance(val, (int, float))):
            raise ValueError(f"Rule '{rule['id']}' uses '{op}' with non-numeric value {val!r}.")
        if op in ("in", "not_in") and not isinstance(val, (list, tuple, set)):
            raise ValueError(f"Rule '{rule['id']}' uses '{op}' without a list value.")
        if op == "matches":
            if not isinstance(val, str):
                raise ValueError(f"Rule '{rule['id']}' uses 'matches' with a non-string regex.")
            try:
                re.compile(val, re.IGNORECASE)
            except re.error as e:
                raise ValueError(f"Rule '{rule['id']}' has an invalid regex '{val}': {e}") from e


def parse_policies_yaml(yaml_text: str) -> list[dict]:
    """Parse and strictly validate a YAML policy document containing a top-level 'rules' list."""
    try:
        data = yaml.safe_load(yaml_text)
    except yaml.YAMLError as e:
        raise ValueError(f"Invalid YAML syntax: {e}") from e
    if not isinstance(data, dict) or not isinstance(data.get("rules"), list):
        raise ValueError("Policy YAML must contain a top-level 'rules:' list.")
    rules = data["rules"]
    seen_ids: set[str] = set()
    for rule in rules:
        validate_rule_strict(rule)
        rid = rule["id"]
        if rid in seen_ids:
            raise ValueError(f"Duplicate rule id: '{rid}'.")
        seen_ids.add(rid)
    return rules


def load_policies(path=DEFAULT_PATH) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        data = yaml.safe_load(f)
    rules = data["rules"]
    for rule in rules:
        _validate(rule)
    return rules


def get_rules() -> list[dict]:
    global _cache
    if _cache is None:
        _cache = load_policies()
    return _cache


def _holds(cond: dict, ctx: dict) -> bool:
    if cond["field"] not in ctx:
        return False
    return OPS[cond["op"]](ctx[cond["field"]], cond["value"])


def evaluate_policies(action: ProposedAction, rules=None) -> list[Finding]:
    rules = rules if rules is not None else get_rules()
    ctx = build_context(action)
    findings = []
    for rule in rules:
        tools = rule["tool"]
        tools = [tools] if isinstance(tools, str) else tools
        if "*" not in tools and action.tool not in tools:
            continue
        if all(_holds(c, ctx) for c in rule["when"]):
            findings.append(
                Finding(stage="policy", rule_id=rule["id"], effect=Decision(rule["effect"]), reason=rule["reason"])
            )
    return findings