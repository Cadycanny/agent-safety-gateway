"""Core data types used by every part of the gateway."""
import uuid
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field


class Decision(str, Enum):
    APPROVE = "APPROVE"
    MODIFY = "MODIFY"
    ESCALATE = "ESCALATE"
    REJECT = "REJECT"


class Risk(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ProposedAction(BaseModel):
    """One tool call that an agent wants to make. The gateway judges this before anything runs."""

    action_id: str = Field(default_factory=lambda: uuid.uuid4().hex[:8])
    session_id: str = "session-1"
    user_id: str  # who the agent is acting for
    objective: str  # what the user asked the agent to do
    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    # where the instruction behind this action came from:
    # "user" = typed by the user, "tool_output" = found inside an email, web page, file, etc.
    provenance: Literal["user", "tool_output"] = "user"