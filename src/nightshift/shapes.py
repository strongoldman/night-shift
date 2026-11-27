"""Data shapes (SPEC §2): Event, Alert, Decision."""
from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Optional

OUTCOMES = ("failure", "invalid_user", "success", "refused", "bad_request")
FINAL_ACTIONS = ("block", "close", "escalate")


@dataclass
class LineRef:
    file: str
    offset: int
    line_no: int


@dataclass
class Event:
    time: datetime
    source: Optional[str]          # canonical address text, or None if invalid
    user: str
    outcome: str
    port: Optional[int] = None
    program: str = ""
    user_agent: Optional[str] = None
    ref: Optional[LineRef] = None
    flags: list = field(default_factory=list)
    raw_source: str = ""           # as written in the input

    @property
    def failed(self):
        return self.outcome in ("failure", "invalid_user")


@dataclass
class Alert:
    alert_id: int                  # internal counter, never taken from input (L2)
    kind: str                      # builder trigger kind
    key: str                       # source, source+user, /64 prefix or user
    events: list
    window_start: datetime
    window_end: datetime
    truncated: bool = False
    parent_id: Optional[int] = None
    counts: dict = field(default_factory=dict)


@dataclass
class Decision:
    alert_id: int
    alert_type: str
    rule: str
    confidence: float
    candidate_action: str
    source: Optional[str] = None
    ai: dict = field(default_factory=lambda: {"used": False})
    gate_steps: list = field(default_factory=list)
    would_do: str = "escalate"
    final_action: str = "escalate"
    permission_key: str = ""
    permission_state: str = ""
    verified: Optional[dict] = None
    tags: list = field(default_factory=list)
    reasons: list = field(default_factory=list)
    refusal: Optional[str] = None
    priority: str = "normal"
    ttl_s: Optional[int] = None
    underlying: Optional[str] = None   # what the counts alone say (injection only)

    def to_dict(self):
        return asdict(self)
