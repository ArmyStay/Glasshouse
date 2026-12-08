"""Conservative correlations over recovered actions.

This module deliberately calls its output *co-occurrence findings*. Memory
addresses are locations, not timestamps; nearby offsets do not prove that one
action happened before another or that a later request carried the data read.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

from .model import Action, Kind, Risk


@dataclass(frozen=True)
class EvidenceRecord:
    pid: int
    process: str
    offset: int
    action: Action


@dataclass(frozen=True)
class RuleFinding:
    rule_id: str
    pid: int
    process: str
    evidence: Tuple[EvidenceRecord, ...]
    risk: Risk
    confidence: float
    caveat: str
    timestamp_ms: Optional[int] = None

    @property
    def evidence_offsets(self) -> Tuple[int, ...]:
        return tuple(sorted({record.offset for record in self.evidence}))


def _origin(value: str) -> str:
    """Return normalized scheme + host + port, or empty for non-HTTP URLs."""
    try:
        parts = urlsplit(value)
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            return ""
        port = parts.port
        default = 80 if parts.scheme.lower() == "http" else 443
        suffix = f":{port}" if port and port != default else ""
        return f"{parts.scheme.lower()}://{parts.hostname.lower()}{suffix}"
    except (ValueError, TypeError):
        return ""


def _sensitive_access(action: Action) -> bool:
    if action.kind in (Kind.READ_COOKIES, Kind.READ_STORAGE):
        return True
    return action.kind == Kind.EVALUATE and bool(
        set(action.flags) & {"cookie_access", "storage_access", "credential_access"}
    )


def _network_request(action: Action) -> bool:
    # Netscan observations are not protocol requests and must not satisfy this
    # rule: we need an actual recovered HTTP(S) request record.
    if action.framework not in ("cdp", "playwright"):
        return False
    if action.kind != Kind.NETWORK:
        return False
    return bool(_origin(action.target))


def find_new_origin_after_sensitive(records: Iterable[EvidenceRecord]) -> List[RuleFinding]:
    """Use real protocol wall times to find a sensitive read followed by a new origin.

    Records without wall-clock timestamps are skipped. Unlike the address-span
    heuristic below, this rule has an observed ordering signal, but still does
    not prove that the new request contains the sensitive data.
    """
    by_pid = {}
    for record in records:
        if record.action.timestamp_ms is not None:
            by_pid.setdefault(record.pid, []).append(record)

    findings = []
    caveat = (
        "Ordered by wall-clock timestamps carried by recovered protocol records; "
        "this does not prove causation or that sensitive data was transmitted."
    )
    for pid, process_records in by_pid.items():
        ordered = sorted(process_records, key=lambda item: (item.action.timestamp_ms, item.offset))
        current_origin = ""
        prior_navigation = None
        sensitive_read = None
        for record in ordered:
            action = record.action
            origin = _origin(action.target)
            if action.kind == Kind.NAVIGATE and origin:
                if sensitive_read is not None and current_origin and origin != current_origin:
                    evidence = tuple(sorted((prior_navigation, sensitive_read, record), key=lambda item: item.offset))
                    findings.append(RuleFinding(
                        rule_id="new_origin_after_sensitive",
                        pid=pid,
                        process=record.process,
                        evidence=evidence,
                        risk=Risk.MEDIUM,
                        confidence=.65,
                        caveat=caveat,
                        timestamp_ms=action.timestamp_ms,
                    ))
                    # One alert per sensitive-read episode; reset at the new page.
                    sensitive_read = None
                current_origin = origin
                prior_navigation = record
            elif _sensitive_access(action) and current_origin:
                sensitive_read = record
            elif _network_request(action) and sensitive_read is not None and current_origin:
                if origin and origin != current_origin:
                    evidence = tuple(sorted((prior_navigation, sensitive_read, record), key=lambda item: item.offset))
                    findings.append(RuleFinding(
                        rule_id="new_origin_after_sensitive",
                        pid=pid,
                        process=record.process,
                        evidence=evidence,
                        risk=Risk.MEDIUM,
                        confidence=.65,
                        caveat=caveat,
                        timestamp_ms=action.timestamp_ms,
                    ))
                    sensitive_read = None
    findings.sort(key=lambda item: (item.pid, item.evidence_offsets))
    return findings


def find_possible_sensitive_transfer(
    records: Iterable[EvidenceRecord], max_offset_span: int = 16 * 1024 * 1024
) -> List[RuleFinding]:
    """Find close-in-memory navigation, sensitive-read, and cross-origin requests.

    A finding needs all three categories in the same process and within a
    bounded virtual-address span. The network URL must differ in origin from a
    recovered navigation URL. This is a review lead, not a temporal sequence
    or proof of exfiltration.
    """
    if max_offset_span < 0:
        raise ValueError("max_offset_span must be non-negative")
    by_pid = {}
    for record in records:
        by_pid.setdefault(record.pid, []).append(record)

    findings = []
    emitted = set()
    caveat = (
        "Co-located memory records only; offsets are not timestamps. This does "
        "not establish action order, causation, or data transfer."
    )
    for pid, process_records in by_pid.items():
        process_records.sort(key=lambda item: item.offset)
        navs = [r for r in process_records if r.action.kind == Kind.NAVIGATE and _origin(r.action.target)]
        sensitive = [r for r in process_records if _sensitive_access(r.action)]
        requests = [r for r in process_records if _network_request(r.action)]
        for secret in sensitive:
            nearby = [r for r in process_records if abs(r.offset - secret.offset) <= max_offset_span]
            nearby_navs = [r for r in navs if r in nearby]
            nearby_requests = [r for r in requests if r in nearby]
            if not nearby_navs:
                continue
            navigation_origins = {_origin(item.action.target) for item in nearby_navs}
            for request in nearby_requests:
                request_origin = _origin(request.action.target)
                if not request_origin or request_origin in navigation_origins:
                    continue
                # Keep a compact, reproducible evidence set: the closest nav
                # and a single cross-origin request around this sensitive read.
                nav = min(nearby_navs, key=lambda item: abs(item.offset - secret.offset))
                key = (pid, nav.offset, secret.offset, request.offset)
                if key in emitted:
                    continue
                emitted.add(key)
                evidence = tuple(sorted((nav, secret, request), key=lambda item: item.offset))
                findings.append(RuleFinding(
                    rule_id="possible_sensitive_cross_origin_activity",
                    pid=pid,
                    process=secret.process,
                    evidence=evidence,
                    risk=Risk.MEDIUM,
                    confidence=0.45,
                    caveat=caveat,
                ))
    findings.sort(key=lambda item: (item.pid, item.evidence_offsets))
    return findings
