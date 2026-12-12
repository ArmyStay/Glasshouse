"""Pair recovered CDP responses with their commands (attempts vs outcomes).

Pairing needs independent evidence that the records belong to one transport.
Matching IDs alone are not proof.  Two kinds of evidence are accepted:
``trusted_transport=True`` when the caller has proven a single connection and
lifetime for the whole record set, and ``trusted_pairs`` when a kernel handle
walk proved a *two-sided* debug-pipe link between exactly two processes.  A
pair only counts when both of its processes have recovered records here: a
one-sided debug-pipe handle (peer not found) is not a transport.
"""
from __future__ import annotations

from typing import Iterable


def pair_responses(records: Iterable, *, trusted_transport: bool = False,
                   trusted_pairs: Iterable[Iterable[int]] = ()) -> int:
    """Attach response outcomes to recovered command actions in place.

    Commands with an error response get ``outcome="error"`` and the
    ``command_error`` flag with halved confidence; a paired result sets
    ``outcome="result"``.  Returns the number of responses matched.
    """
    records = list(records)
    # Heap residue does not identify the protocol connection. Even a unique
    # ID can collide with a missing command from another client or lifetime.
    # ``trusted_transport`` covers the whole set; ``trusted_pairs`` covers the
    # process pairs a two-sided handle match proved, and only while both ends
    # of the pair actually have records in this set.
    present = {record.pid for record in records}
    pairs = [tuple(sorted({int(pid) for pid in pair})) for pair in trusted_pairs]
    trusted = None if trusted_transport else {
        pid for pair in pairs if len(pair) == 2 and set(pair) <= present for pid in pair
    }

    def _trusted(record) -> bool:
        return trusted is None or record.pid in trusted

    # Untagged responses can be Playwright or CDP; never guess when a
    # Playwright request with the same id is present in the process.
    ambiguous = {(r.pid, r.action.message_id) for r in records
                 if r.action.framework == "playwright" and r.action.direction != "response"}
    commands = {}
    for record in records:
        action = record.action
        if action.framework != "cdp" or action.direction == "response" or action.message_id is None:
            continue
        if not _trusted(record):
            continue
        commands.setdefault((record.pid, action.session, action.message_id), []).append(action)

    matched = 0
    for record in records:
        action = record.action
        if action.framework != "cdp" or action.direction != "response":
            continue
        if not _trusted(record):
            action.add_flag("response_transport_unverified")
            continue
        if not action.session and (record.pid, action.message_id) in ambiguous:
            action.add_flag("ambiguous_response_protocol")
            continue
        targets = commands.get((record.pid, action.session, action.message_id))
        if not targets:
            continue
        matched += 1
        action.add_flag("transport_trusted_by_handle_evidence" if trusted is not None else "transport_trusted_by_connection")
        for command in targets:
            command.add_flag("transport_trusted_by_handle_evidence" if trusted is not None else "transport_trusted_by_connection")
            if action.outcome == "error":
                command.outcome = "error"
                command.add_flag("command_error")
                command.confidence = round(command.confidence * 0.5, 2)
            elif command.outcome is None:
                command.outcome = "result"
    return matched
