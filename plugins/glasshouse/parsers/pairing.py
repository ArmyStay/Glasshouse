"""Pair recovered CDP responses with their commands (attempts vs outcomes).

A recovered command message proves an *attempt*.  The matching response
(``{"id":N,"result":...}`` or ``{"id":N,"error":...}``) proves the outcome:
a denied ``Storage.getCookies`` must not be reported as a successful cookie
read.  Pairing key is (pid, session, message_id).
"""
from __future__ import annotations

from typing import Iterable


def pair_responses(records: Iterable) -> int:
    """Attach response outcomes to recovered command actions in place.

    Commands with an error response get ``outcome="error"`` and the
    ``command_error`` flag with halved confidence; a paired result sets
    ``outcome="result"``.  Returns the number of responses matched.
    """
    commands = {}
    for record in records:
        action = record.action
        if action.direction == "response" or action.message_id is None:
            continue
        commands.setdefault((record.pid, action.session, action.message_id), []).append(action)

    matched = 0
    for record in records:
        action = record.action
        if action.direction != "response":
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
