"""Populate each record's ``corroboration`` from independent evidence layers.

A recovered protocol message is one layer.  A kernel handle walk that proves
the process holds the browser's debug pipe is a second, independent layer; a
netscan socket pair or a VAD section-object path is a third.  Today those
records sit next to each other in the output as peers, and confidence is
hand-assigned per record.  This module links the layers per process and
derives a small confidence increment from agreement, so ``confidence`` means
"how many independent sources back this row" rather than a private guess.

The increment is deliberately small and capped: shared provenance is not
proof of causation, and two layers can both be wrong in the same direction.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, Iterable, Optional

#: Layer names carried in ``corroboration`` entries.
KERNEL_HANDLE = "kernel_handle"
NETWORK_SOCKET = "network_socket"
VAD_SECTION = "vad_section"
PROTOCOL_RECORD = "protocol_record"
CANARY = "canary"

_PROTOCOL_FRAMEWORKS = frozenset({"cdp", "playwright", "mcp", "bidi"})
_NON_EVIDENCE_SOURCES = frozenset({"candidate-selection", "scan-coverage"})


def layer_of(row: Dict[str, Any]) -> Optional[str]:
    """Return the evidence layer a record belongs to, or None.

    Coverage/diagnostic rows and YARA triage rows are not evidence and never
    corroborate anything (triage is a pointer, not a finding).
    """
    flags = row.get("flags") or ()
    if "triage_only_not_evidence" in flags or "yara_triage" in flags:
        return None
    if row.get("role") == "coverage" or row.get("source") in _NON_EVIDENCE_SOURCES:
        return None
    if row.get("framework") == "kernel" or row.get("role") == "transport":
        return KERNEL_HANDLE
    if row.get("framework") == "network" or row.get("source") == "netscan":
        return NETWORK_SOCKET
    if row.get("source") == "vad-control-area":
        return VAD_SECTION
    if "canary_match" in flags:
        return CANARY
    if row.get("framework") in _PROTOCOL_FRAMEWORKS:
        return PROTOCOL_RECORD
    return None


def attach_corroboration(rows: Iterable[Dict[str, Any]], *, bump: float = 0.15) -> int:
    """Fill ``row["corroboration"]`` and return how many rows gained backing.

    Only other layers of the *same process* count.  A row keeps its own
    confidence when nothing independent backs it, and confidence is never
    lowered here: absent corroboration is reported by the empty list, not by
    silently rescoring every row down.
    """
    rows = list(rows)
    by_pid = defaultdict(lambda: defaultdict(int))
    for row in rows:
        layer = layer_of(row)
        if layer is not None:
            by_pid[row.get("pid")][layer] += 1

    updated = 0
    for row in rows:
        layer = layer_of(row)
        if layer is None:
            continue
        peers = {name: count for name, count in by_pid[row.get("pid")].items() if name != layer}
        row["corroboration"] = [{"layer": name, "records": count} for name, count in sorted(peers.items())]
        if not peers:
            continue
        flags = row.setdefault("flags", [])
        for flag in ("corroborated", f"corroborated_by_{len(peers)}_layers"):
            if flag not in flags:
                flags.append(flag)
        try:
            # Distinct layers, capped: five agreeing layers must not turn a
            # weak row into certainty.
            row["confidence"] = round(
                min(1.0, float(row.get("confidence") or 0.0) + min(0.3, bump * len(peers))), 2)
        except (TypeError, ValueError):
            pass
        updated += 1
    return updated
