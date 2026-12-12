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
from functools import lru_cache
from pathlib import Path
import ipaddress
from typing import Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

from .model import SENSITIVE_KINDS, Action, Kind, Risk
from .pw_lifecycle import context_groups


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


@lru_cache(maxsize=1)
def _suffix_rules():
    rules = set()
    for line in Path(__file__).with_name("public_suffix_list.dat").read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("//"):
            continue
        try:
            rules.add(line.encode("idna").decode("ascii").lower())
        except UnicodeError:
            continue
    return rules

def _site(value: str) -> str:
    """Registrable site using the vendored PSL, including private suffixes."""
    try:
        parts = urlsplit(value)
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            return ""
        host = parts.hostname.rstrip(".").encode("idna").decode("ascii").lower()
        try:
            return str(ipaddress.ip_address(host))
        except ValueError:
            pass
        labels = host.split(".")
        rules = _suffix_rules()
        suffix_len = 1
        for i in range(len(labels)):
            candidate = ".".join(labels[i:])
            if "!" + candidate in rules:
                suffix_len = len(labels) - i - 1
                break
            if candidate in rules:
                suffix_len = max(suffix_len, len(labels) - i)
            if i > 0 and "*." + candidate in rules:
                suffix_len = max(suffix_len, len(labels) - i + 1)
        return ".".join(labels[-min(len(labels), suffix_len + 1):])
    except (ValueError, TypeError, UnicodeError):
        return ""


def _same_site(left: str, right: str) -> bool:
    return bool(left) and left == right


def _sensitive_access(action: Action) -> bool:
    # A command with a paired error response was denied: an attempt, not a
    # successful read, so it must not complete a sensitive-access sequence.
    if action.outcome == "error":
        return False
    # Weighted alignment with model.SENSITIVE_KINDS: a page export or file
    # upload is a data-bearing read, while screenshots and page snapshots are
    # cheap and constant in agent loops.  Those two only count when the record
    # itself shows credential-shaped access, so a loop of snapshots cannot
    # saturate the "one finding per sensitive read" bound.
    if action.kind in (Kind.READ_COOKIES, Kind.READ_STORAGE, Kind.EXPORT, Kind.UPLOAD):
        return True
    return bool(set(action.flags) & {"cookie_access", "storage_access", "credential_access"})


def _network_request(action: Action) -> bool:
    # Netscan observations are not protocol requests and must not satisfy this
    # rule: we need an actual recovered HTTP(S) request record.
    if action.framework not in ("cdp", "playwright"):
        return False
    if action.kind != Kind.NETWORK:
        return False
    return bool(_origin(action.target))


def _process_session_groups(records, contexts, require_order_signal=False):
    """Group records per (process, session), folding MCP intent into sessions.

    MCP records carry the synthetic session ``"mcp"``; keying on the framework
    as well would mean an MCP tool call could never share a group with the CDP
    request it produced.  Agent intent is process-level, so MCP records join
    every protocol group of the same process (or form their own when the
    process has none).
    """
    groups, mcp_by_pid = {}, {}
    for record in records:
        action = record.action
        if action.framework == "playwright_lifecycle":
            continue
        if require_order_signal and action.timestamp_ms is None and action.message_id is None:
            continue
        if action.framework == "mcp":
            mcp_by_pid.setdefault(record.pid, []).append(record)
            continue
        session = contexts.get((record.pid, action.session), action.session) if action.framework == "playwright" else action.session
        groups.setdefault((record.pid, session), []).append(record)
    for pid, extras in mcp_by_pid.items():
        sessions = [key for key in groups if key[0] == pid]
        if sessions:
            for key in sessions:
                groups[key] = groups[key] + extras
        else:
            groups[(pid, "mcp")] = extras
    return groups


def _finding_confidence(base: float, evidence: Tuple[EvidenceRecord, ...]) -> float:
    """Score confidence on corroboration, not on 'the method name is known'.

    Evidence from several distinct VAD regions is independent corroboration;
    a single region could hold one planted block of hostile page content, and
    records with no provenance at all are weaker still.  File-backed evidence
    is discounted once, on the action, not again here.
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
    unknown = len(regions) - len(known)
    # Diversity is measured over records that HAVE provenance; missing
    # provenance is penalised separately instead of scoring as agreement.
    diversity = len(set(known)) / len(known) if known else 0.0
    factor = 0.7 + 0.3 * diversity
    if unknown:
        factor *= max(0.75, 1.0 - 0.05 * unknown)
    # File-backed evidence is already discounted on the action itself
    # (``_annotate_hit``); discounting it a second time here double-counted it.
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


def _walk_sequence(ordered, pid, caveat, base_confidence):
    """Walk one ordered sequence of records for the new-origin pattern."""
    findings = []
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
                        caveat, base_confidence,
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
                    caveat, base_confidence,
                ))
                sensitive_read = None
    return findings


def find_new_origin_after_sensitive(records: Iterable[EvidenceRecord]) -> List[RuleFinding]:
    """Use protocol ordering signals to find a sensitive read followed by a new site.

    Wall-clock timestamps are the primary order.  When a (process, session)
    group has no timestamps at all, client-assigned CDP message ids provide a
    weaker order for raw CDP commands (ids are assigned at send time).  State
    is kept per (process, session): a navigation in an unrelated tab or session
    does not complete a sequence, and subframe navigations do not update the
    state.  Unlike the address-span heuristic below, this rule has an observed
    ordering signal, but still does not prove that the new request contains
    the sensitive data.
    """
    records = list(records)
    contexts = context_groups(records)
    by_group = _process_session_groups(records, contexts, require_order_signal=True)

    findings = []
    caveat_ts = (
        "Ordered by wall-clock timestamps carried by recovered protocol records; "
        "this does not prove causation or that sensitive data was transmitted."
    )
    caveat_id = (
        "Ordered by client-assigned CDP message ids recovered from memory; "
        "this does not prove wall-clock order or causation."
    )
    for (pid, session), process_records in sorted(by_group.items()):
        stamped = sorted(
            (r for r in process_records if r.action.timestamp_ms is not None),
            key=lambda item: (item.action.timestamp_ms, item.offset),
        )
        findings.extend(_walk_sequence(stamped, pid, caveat_ts, 0.65))
        if not stamped and any(r.action.framework == "cdp" for r in process_records):
            by_id = sorted(
                (r for r in process_records if r.action.message_id is not None),
                key=lambda item: (item.action.message_id, item.offset),
            )
            findings.extend(_walk_sequence(by_id, pid, caveat_id, 0.5))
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
    records = list(records)
    contexts = context_groups(records)
    by_group = _process_session_groups(records, contexts)

    findings = []
    caveat = (
        "Co-located memory records only; offsets are not timestamps. This does "
        "not establish action order, causation, or data transfer."
    )
    for (pid, session), process_records in sorted(by_group.items()):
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
