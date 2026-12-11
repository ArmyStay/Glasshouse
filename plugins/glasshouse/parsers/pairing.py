"""Pair recovered CDP responses with their commands (attempts vs outcomes).

Automatic pairing is disabled unless the caller independently establishes
one transport and connection lifetime. Matching IDs alone are not proof.
"""
from __future__ import annotations

from typing import Iterable


def pair_responses(records: Iterable, *, trusted_transport: bool = False) -> int:
    """Attach response outcomes to recovered command actions in place.

    Commands with an error response get ``outcome="error"`` and the
    ``command_error`` flag with halved confidence; a paired result sets
    ``outcome="result"``.  Returns the number of responses matched.
    """
    records = list(records)
    # Heap residue does not identify the protocol connection. Even a unique
    # ID can collide with a missing command from another client or lifetime.
    # Production never sets this opt-in: callers may use it only for records
    # independently proven to originate from one connection and lifetime.
    if not trusted_transport:
        for record in records:
            if record.action.direction == "response":
                record.action.add_flag("response_transport_unverified")
        return 0
    # Untagged responses can be Playwright or CDP; never guess when a
    # Playwright request with the same id is present in the process.
    ambiguous = {(r.pid, r.action.message_id) for r in records
                 if r.action.framework == "playwright" and r.action.direction != "response"}
    commands = {}
    for record in records:
        action = record.action
        if action.framework != "cdp" or action.direction == "response" or action.message_id is None:
            continue
        commands.setdefault((record.pid, action.session, action.message_id), []).append(action)

    matched = 0
    for record in records:
        action = record.action
        if action.framework != "cdp" or action.direction != "response":
            continue
        if not action.session and (record.pid, action.message_id) in ambiguous:
            action.add_flag("ambiguous_response_protocol")
            continue
        targets = commands.get((record.pid, action.session, action.message_id))
        if not targets:
            continue
        matched += 1
        for command in targets:
            if action.outcome == "error":
                command.outcome = "error"
                command.add_flag("command_error")
                command.confidence = round(command.confidence * 0.5, 2)
            elif command.outcome is None:
                command.outcome = "result"
    return matched
