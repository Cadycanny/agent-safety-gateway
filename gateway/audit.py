"""Tamper-evident audit log. Every decision and every human action is appended as one JSON line.
Each record contains the hash of the record before it, so editing, deleting or re-ordering any record
breaks the chain and verify() says exactly where. Sensitive values are masked before anything is written."""
import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from gateway.scanner import redact_text

GENESIS = "0" * 64


def _canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)


def compute_hash(record: dict) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    return hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()


def _safe_value(value):
    if isinstance(value, str):
        return redact_text(value)[0][:300]
    if isinstance(value, list):
        return [_safe_value(item) for item in value]
    if isinstance(value, dict):
        return {k: _safe_value(v) for k, v in value.items()}
    return value


def safe_args(arguments: dict) -> dict:
    """Arguments as they are safe to store: sensitive values in text (including nested lists/dicts) are masked."""
    return {k: _safe_value(v) for k, v in arguments.items()}


class AuditLog:
    def __init__(self, path: Optional[str] = "audit_log.jsonl", clock=None):
        self.path = Path(path) if path else None
        self._memory: list[dict] = []
        self._lock = threading.Lock()
        self._clock = clock or (lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))
        records = self.records()
        self._seq = len(records)
        self._prev = records[-1]["hash"] if records else GENESIS

    # ---- reading
    def records(self) -> list[dict]:
        if self.path is None:
            return list(self._memory)
        if not self.path.exists():
            return []
        with open(self.path, encoding="utf-8") as f:
            return [json.loads(line) for line in f if line.strip()]

    # ---- writing
    def append(self, body: dict) -> dict:
        with self._lock:
            self._seq += 1
            record = {"seq": self._seq, "timestamp": self._clock(), **body, "prev_hash": self._prev}
            record["hash"] = compute_hash(record)
            self._prev = record["hash"]
            if self.path is None:
                self._memory.append(record)
            else:
                with open(self.path, "a", encoding="utf-8") as f:
                    f.write(_canonical(record) + "\n")
            return record

    def tamper_in_memory(self, seq_number: int, suffix: str = " (edited)") -> None:
        """Demo helper: alter an in-memory record without recomputing hashes to prove verify() catches edits."""
        if self.path is not None:
            raise RuntimeError("tamper_in_memory() is only available for in-memory demo logs.")
        idx = int(seq_number) - 1
        if idx < 0 or idx >= len(self._memory):
            raise IndexError(f"No record #{seq_number} in audit log.")
        self._memory[idx]["event"] = str(self._memory[idx].get("event", "")) + suffix

    def record_decision(self, action, outcome) -> dict:
        v = outcome.verdict
        judge = None
        if v.judge_verdict is not None:
            j = v.judge_verdict
            judge = {"objective_match": j.objective_match, "injection_suspected": j.injection_suspected,
                     "recommended": j.recommended, "reason": redact_text(j.reason)[0]}
        return self.append({
            "event": "decision",
            "action_id": action.action_id,
            "session_id": action.session_id,
            "user_id": action.user_id,
            "objective": redact_text(action.objective)[0][:300],
            "tool": action.tool,
            "arguments": safe_args(action.arguments),
            "provenance": action.provenance,
            "status": outcome.status,
            "decision": v.decision.value,
            "original_decision": v.original_decision.value if v.original_decision else None,
            "risk": {"level": v.risk.level.value, "score": v.risk.score, "factors": v.risk.factors} if v.risk else None,
            "findings": [{"stage": f.stage, "rule_id": f.rule_id, "effect": f.effect.value, "reason": f.reason}
                         for f in v.findings],
            "judge_used": v.judge_used,
            "judge": judge,
            "modification_notes": v.modification_notes,
            "request_id": outcome.request_id,
            "latency_ms": v.latency_ms,
            "message": redact_text(outcome.message)[0],
        })

    def record_event(self, event: str, request_id: str = "", actor: str = "", detail: str = "") -> dict:
        return self.append({"event": event, "request_id": request_id, "actor": actor, "detail": detail})

    # ---- checking
    def verify_chain(self) -> list[dict]:
        """Inspect every record in the chain and return per-record integrity status."""
        prev = GENESIS
        statuses = []
        for i, rec in enumerate(self.records()):
            issues = []
            if rec.get("seq") != i + 1:
                issues.append("sequence mismatch")
            if rec.get("prev_hash") != prev:
                issues.append("prev_hash mismatch")
            if compute_hash(rec) != rec.get("hash"):
                issues.append("hash tampered")
            statuses.append({
                "seq": rec.get("seq", i + 1),
                "event": rec.get("event", ""),
                "prev_hash": str(rec.get("prev_hash", "")),
                "hash": str(rec.get("hash", "")),
                "ok": not issues,
                "issues": issues,
            })
            prev = rec.get("hash", "")
        return statuses

    def verify(self) -> tuple[bool, int, str]:
        """Returns (ok, index_of_first_problem, message). Index is 0-based, -1 when everything is fine."""
        prev = GENESIS
        for i, rec in enumerate(self.records()):
            if rec.get("seq") != i + 1:
                return False, i, f"Record {i + 1} is out of order or a record is missing."
            if rec.get("prev_hash") != prev:
                return False, i, f"Record {i + 1} does not follow the record before it."
            if compute_hash(rec) != rec.get("hash"):
                return False, i, f"Record {i + 1} has been changed."
            prev = rec["hash"]
        return True, -1, "The log is intact."