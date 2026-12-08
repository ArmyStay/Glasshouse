"""Conservative correlations over recovered actions.

This module deliberately calls its output *co-occurrence findings*. Memory
addresses are locations, not timestamps; nearby offsets do not prove that one
action happened before another or that a later request carried the data read.

State is kept per (process, session): activity in one browser tab or CDP
session must not complete a sequence started in another.  Origins are compared
by *site* (registrable domain), because ``www.x -> api.x`` is not a new
destination, and subframe navigations (ads, iframes) never complete the
sequence.  Each sensitive read yields at most one finding.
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
    #: VAD region the record was recovered from, when the scanner knew it.
    region: Optional[object] = None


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
    session: str = ""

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


#: Common second-level registry labels under ccTLDs (example.co.uk etc.).
_MULTI_LABEL_SUFFIXES = frozenset({
    "co", "com", "org", "net", "gov", "ac", "edu", "ne", "or", "go", "gob",
    "gen", "firm", "ind", "web", "sch", "ltd", "plc",
})


def _site(value: str) -> str:
    """Registrable-domain approximation of a URL host, or empty.

    ``www.shop.example`` and ``api.shop.example`` share a site; an unrelated
    registrable domain does not.  A small suffix list handles common
    multi-label ccTLDs; the result is a heuristic label, not a public-suffix
    database lookup.
    """
    try:
        parts = urlsplit(value)
    except (ValueError, TypeError):
        return ""
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        return ""
    labels = parts.hostname.lower().split(".")
    if len(labels) >= 3 and labels[-2] in _MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:]) if len(labels) >= 2 else labels[0]


def _same_site(left: str, right: str) -> bool:
    return bool(left) and left == right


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


def _finding_confidence(base: float, evidence: Tuple[EvidenceRecord, ...]) -> float:
    """Score confidence on corroboration, not on 'the method name is known'.

    Evidence from several distinct VAD regions is independent corroboration;
    a single region could hold one planted block of hostile page content.
    File-backed regions (page cache, mapped files) weaken the score further.
    """
    if not evidence:
        return 0.0
    regions = []
    file_backed = False
    for record in evidence:
        region = getattr(record, "region", None)
        if region is None:
            regions.append(None)
        else:
            regions.append((int(getattr(region, "start", 0)), int(getattr(region, "size", 0))))
            if getattr(region, "path", ""):
                file_backed = True
    known = [item for item in regions if item is not None]
    diversity = len(set(known)) / len(evidence) if known else 1.0
    factor = 0.7 + 0.3 * diversity
    if file_backed:
        factor *= 0.6
    return round(base * factor, 2)


def _new_origin_finding(rule_id: str, pid: int, process: str, evidence, timestamp_ms, caveat, base_confidence) -> RuleFinding:
    evidence_tuple = tuple(sorted(evidence, key=lambda item: item.offset))
    return RuleFinding(
        rule_id=rule_id,
        pid=pid,
        process=process,
        evidence=evidence_tuple,
        risk=Risk.MEDIUM,
        confidence=_finding_confidence(base_confidence, evidence_tuple),
        caveat=caveat,
        timestamp_ms=timestamp_ms,
    )


def find_new_origin_after_sensitive(records: Iterable[EvidenceRecord]) -> List[RuleFinding]:
    """Use real protocol wall times to find a sensitive read followed by a new site.

    Records without wall-clock timestamps are skipped.  State is kept per
    (process, session): a navigation in an unrelated tab or session does not
    complete a sequence.  Subframe navigations do not update the state.  Unlike
    the address-span heuristic below, this rule has an observed ordering
    signal, but still does not prove that the new request contains the
    sensitive data.
    """
    by_group = {}
    for record in records:
        if record.action.timestamp_ms is not None:
            by_group.setdefault((record.pid, record.action.session), []).append(record)

    findings = []
    caveat = (
        "Ordered by wall-clock timestamps carried by recovered protocol records; "
        "this does not prove causation or that sensitive data was transmitted."
    )
    for (pid, session), process_records in by_group.items():
        ordered = sorted(process_records, key=lambda item: (item.action.timestamp_ms, item.offset))
        current_site = ""
        prior_navigation = None
        sensitive_read = None
        for record in ordered:
            action = record.action
            site = _site(action.target)
            if action.kind == Kind.NAVIGATE:
                if "subframe" in action.flags:
                    continue
                if site:
                    if sensitive_read is not None and current_site and not _same_site(site, current_site):
                        findings.append(_new_origin_finding(
                            "new_origin_after_sensitive", pid, record.process,
                            (prior_navigation, sensitive_read, record), action.timestamp_ms,
                            caveat, 0.65,
                        ))
                        # One alert per sensitive-read episode; reset at the new page.
                        sensitive_read = None
                    current_site = site
                    prior_navigation = record
            elif _sensitive_access(action) and current_site:
                sensitive_read = record
            elif _network_request(action) and sensitive_read is not None and current_site:
                if site and not _same_site(site, current_site):
                    findings.append(_new_origin_finding(
                        "new_origin_after_sensitive", pid, record.process,
                        (prior_navigation, sensitive_read, record), action.timestamp_ms,
                        caveat, 0.65,
                    ))
                    sensitive_read = None
    findings.sort(key=lambda item: (item.pid, item.evidence_offsets))
    return findings


def find_possible_sensitive_transfer(
    records: Iterable[EvidenceRecord], max_offset_span: int = 16 * 1024 * 1024
) -> List[RuleFinding]:
    """Find close-in-memory navigation, sensitive-read, and cross-site requests.

    A finding needs all three categories in the same process and session and
    within a bounded virtual-address span.  The network URL must differ in
    site from a recovered navigation URL.  At most one finding is emitted per
    sensitive read (the closest navigation and a representative request), so
    output is bounded by the number of sensitive reads.  This is a review
    lead, not a temporal sequence or proof of exfiltration.
    """
    if max_offset_span < 0:
        raise ValueError("max_offset_span must be non-negative")
    by_group = {}
    for record in records:
        by_group.setdefault((record.pid, record.action.session), []).append(record)

    findings = []
    caveat = (
        "Co-located memory records only; offsets are not timestamps. This does "
        "not establish action order, causation, or data transfer."
    )
    for (pid, session), process_records in by_group.items():
        process_records.sort(key=lambda item: item.offset)
        navs = [r for r in process_records if r.action.kind == Kind.NAVIGATE and _origin(r.action.target)]
        sensitive = [r for r in process_records if _sensitive_access(r.action)]
        requests = [r for r in process_records if _network_request(r.action)]
        if not navs or not sensitive or not requests:
            continue
        for secret in sensitive:
            lo, hi = secret.offset - max_offset_span, secret.offset + max_offset_span
            nearby_navs = [r for r in navs if lo <= r.offset <= hi]
            if not nearby_navs:
                continue
            navigation_sites = {_site(item.action.target) for item in nearby_navs}
            nearby_requests = [r for r in requests if lo <= r.offset <= hi]
            # One grouped finding per sensitive read: keep the closest
            # navigation and the closest request that leaves the known sites.
            cross_site = [
                r for r in nearby_requests
                if _site(r.action.target) and _site(r.action.target) not in navigation_sites
            ]
            if not cross_site:
                continue
            nav = min(nearby_navs, key=lambda item: abs(item.offset - secret.offset))
            request = min(cross_site, key=lambda item: abs(item.offset - secret.offset))
            evidence = tuple(sorted((nav, secret, request), key=lambda item: item.offset))
            findings.append(RuleFinding(
                rule_id="possible_sensitive_cross_origin_activity",
                pid=pid,
                process=secret.process,
                evidence=evidence,
                risk=Risk.MEDIUM,
                confidence=_finding_confidence(0.45, evidence),
                caveat=caveat,
                session=session,
            ))
    findings.sort(key=lambda item: (item.pid, item.evidence_offsets))
    return findings
