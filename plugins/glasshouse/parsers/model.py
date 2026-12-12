"""Data model shared by every Glasshouse parser.

An :class:`Action` is one thing somebody did to a browser through an
automation channel: a navigation, a click, text typed into a field, a cookie
read, and so on.  Parsers turn protocol-specific messages into Actions so the
plugin can present one timeline no matter which framework drove the browser.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


class Kind(str, Enum):
    """What the action did, independent of the protocol that carried it."""

    NAVIGATE = "navigate"
    CLICK = "click"
    TYPE = "type"
    SELECT = "select"
    EVALUATE = "evaluate"
    READ_COOKIES = "read_cookies"
    WRITE_COOKIES = "write_cookies"
    READ_STORAGE = "read_storage"
    READ_PAGE = "read_page"
    SCREENSHOT = "screenshot"
    EXPORT = "export"
    DOWNLOAD = "download"
    UPLOAD = "upload"
    WRITE_STORAGE = "write_storage"
    ATTACH = "attach"
    NEW_TARGET = "new_target"
    NETWORK = "network"
    INTERCEPT = "intercept"
    PERMISSION = "permission"
    SECURITY = "security"
    LIFECYCLE = "lifecycle"
    OTHER = "other"


class Risk(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


RISK_ORDER: Dict[Risk, int] = {Risk.INFO: 0, Risk.LOW: 1, Risk.MEDIUM: 2, Risk.HIGH: 3}

#: Kinds that read data an attacker would want to steal.
SENSITIVE_KINDS = frozenset(
    {
        Kind.READ_COOKIES,
        Kind.READ_STORAGE,
        Kind.READ_PAGE,
        Kind.SCREENSHOT,
        Kind.EXPORT,
        Kind.UPLOAD,
    }
)


@dataclass
class Action:
    """One recovered control-plane action."""

    framework: str  # "cdp", "playwright", "network"
    direction: str  # "command", "event"
    method: str  # e.g. "Input.insertText" or "Page.fill"
    kind: Kind
    target: str = ""  # URL, CSS selector or coordinates
    detail: str = ""  # typed text, JS expression, header names ... (redacted)
    risk: Risk = Risk.INFO
    flags: List[str] = field(default_factory=list)
    timestamp_ms: Optional[int] = None  # wall clock, when the protocol records it
    session: str = ""  # CDP sessionId / Playwright guid
    message_id: Optional[int] = None
    source: str = ""  # script file:line, when the protocol records it
    confidence: float = 1.0
    #: Paired response outcome: "result", "error", or None when unpaired.
    #: A command without a recovered response is an *attempt*; only a paired
    #: "result" proves the browser accepted it.
    outcome: Optional[str] = None
    #: Independent backing for this record, filled by
    #: ``parsers.corroboration.attach_corroboration``: one entry per other
    #: evidence layer of the same process (``kernel_handle``,
    #: ``network_socket``, ``vad_section``, ``protocol_record``, ``canary``).
    #: Agreement adds a small, capped confidence increment; it is not proof.
    corroboration: List[Any] = field(default_factory=list)

    def add_flag(self, flag: str, risk: Optional[Risk] = None) -> None:
        """Add a flag once and optionally raise the risk (never lower it)."""
        if flag not in self.flags:
            self.flags.append(flag)
        if risk is not None and RISK_ORDER[risk] > RISK_ORDER[self.risk]:
            self.risk = risk

    def key(self) -> Tuple:
        """Identity used for de-duplication.  Two hits with the same key are
        the same message seen twice (freed buffers, overlapping chunks)."""
        return (
            self.framework,
            self.direction,
            self.method,
            self.target,
            self.detail,
            self.session,
            self.message_id,
            self.timestamp_ms,
            self.source,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "framework": self.framework,
            "direction": self.direction,
            "method": self.method,
            "kind": self.kind.value,
            "target": self.target,
            "detail": self.detail,
            "risk": self.risk.value,
            "flags": list(self.flags),
            "timestamp_ms": self.timestamp_ms,
            "session": self.session,
            "message_id": self.message_id,
            "source": self.source,
            "confidence": self.confidence,
            "outcome": self.outcome,
        }


def clip(text: str, limit: int = 300) -> str:
    """Shorten long strings for table output."""
    text = text.replace("\n", "\\n").replace("\r", "\\r").replace("\t", " ")
    if len(text) > limit:
        return text[: limit - 3] + "..."
    return text
