"""Chunked scanner for process-memory regions."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Iterable, Iterator, List, Optional, Sequence, Tuple

from .jsonstream import JsonObjectFinder
from .model import Action
from . import anchors, cdp, mcp, playwright


@dataclass(frozen=True)
class Region:
    start: int
    size: int
    private: bool = True
    path: str = ""
    protection: str = ""


@dataclass
class Hit:
    # Absolute address of the opening brace of the recovered JSON message.
    offset: int
    action: Action
    # VAD region the message was recovered from (evidence provenance).
    region: Optional[Region] = None


def _looks_utf16le(data: bytes) -> int:
    """Return the phase (0 or 1) of a plausible UTF-16LE ASCII run, else -1.

    .NET, Java and PowerShell heaps store protocol messages as UTF-16LE.
    Detection samples the head of the chunk: paired ASCII code units leave
    their high byte zero.
    """
    sample = data[:8192]
    if len(sample) < 32:
        return -1
    best_phase, best_score = -1, 0.0
    for phase in (0, 1):
        lows, highs = sample[phase::2], sample[phase + 1 :: 2]
        count = min(len(lows), len(highs))
        if count < 16:
            continue
        good = 0
        for low, high in zip(lows[:count], highs[:count]):
            if high == 0 and (0x20 <= low < 0x7F or low in (0x09, 0x0A, 0x0D)):
                good += 1
        score = good / count
        if score > best_score:
            best_phase, best_score = phase, score
    return best_phase if best_score >= 0.6 else -1


def _expand_utf16le(data: bytes, phase: int) -> bytes:
    """Collapse UTF-16LE code units to a UTF-8-safe workspace.

    ASCII units pass through one byte per unit, so JSON structure and
    ``\\uXXXX`` escapes survive; non-ASCII units become ``?`` placeholders
    (the map back to source offsets stays uniform).  Control characters are
    kept: the JSON decoder rejects them inside strings anyway, exactly as it
    would for the unexpanded bytes.
    """
    out = bytearray(data[:phase])
    body = data[phase:]
    n = (len(body) // 2) * 2
    lows, highs = body[:n:2], body[1:n:2]
    if highs.count(0) == len(highs):
        out += lows
    else:
        block = 4096
        for base in range(0, len(lows), block):
            low_block, high_block = lows[base : base + block], highs[base : base + block]
            if high_block.count(0) == len(high_block):
                out += low_block
            else:
                for low, high in zip(low_block, high_block):
                    out.append(low if high == 0 else 0x3F)
    out += body[n:]
    return bytes(out)


def _utf16_map(phase: int, n: int):
    """Map workspace offsets back to chunk offsets for _expand_utf16le."""
    half = n // 2

    def src(index: int) -> int:
        if index < phase:
            return index
        if index < phase + half:
            return phase + 2 * (index - phase)
        return index + half

    return src


def classify_unreadable(exc: BaseException) -> str:
    """Map a Volatility layer error to a Windows page-state reason.

    The taxonomy follows the layer's own exception hierarchy and the PTE
    entry the paged exceptions carry:

    * ``SwappedInvalidAddressException`` — the page lives in the pagefile
      ("paged-out"); attaching the pagefile as a swap layer (volatility3's
      ``single_swap_locations`` / ``--single-swap-locations``) resolves it.
    * ``PagedInvalidAddressException`` with a zero entry — demand-zero /
      never-written page; with a non-zero entry — transition page.
    * plain ``InvalidAddressException`` — not mapped at all.
    * anything else — "error" (counted, never silently dropped).
    """
    try:
        from volatility3.framework import exceptions
    except Exception:
        return "error"
    try:
        if isinstance(exc, exceptions.SwappedInvalidAddressException):
            return "paged-out"
        if isinstance(exc, exceptions.PagedInvalidAddressException):
            return "demand-zero" if not getattr(exc, "entry", 0) else "transition"
        if isinstance(exc, exceptions.InvalidAddressException):
            return "unmapped"
    except Exception:
        pass
    return "error"


def coverage_summary(scan_stats: Iterable[dict]) -> dict:
    """Aggregate per-process scanner stats into one scan-coverage summary.

    Returns ``{"scanned": bytes, "unreadable": bytes, "by_reason": {...}}``.
    ``unreadable`` is the sum of the per-reason counters: read failures
    classified by :func:`classify_unreadable` plus VAD ranges the layer would
    not map (counted as ``unmapped``).
    """
    totals = {"scanned": 0, "unreadable": 0, "by_reason": {}}
    for stats in scan_stats or ():
        totals["scanned"] += int(stats.get("bytes_scanned", 0))
        for reason, count in (stats.get("bytes_unreadable_by_reason") or {}).items():
            totals["by_reason"][reason] = totals["by_reason"].get(reason, 0) + int(count)
    totals["unreadable"] = sum(totals["by_reason"].values())
    return totals


def coverage_record(scan_stats: Iterable[dict]) -> Optional[dict]:
    """Record-set form of the scan-coverage line.

    Returns None when nothing was scanned; otherwise carries the human line
    (``scanned 412 MiB; 88 MiB unreadable (paged-out 61, transition 19,
    unmapped 8)``) plus structured bytes for ``verdict.json``.
    """
    stats = list(scan_stats or ())
    if not stats:
        return None
    totals = coverage_summary(stats)
    mib = 1024 * 1024
    reasons = ", ".join(f"{name} {count / mib:.0f}"
                        for name, count in sorted(totals["by_reason"].items())) or "no unreadable pages"
    return {
        "detail": (f"scanned {totals['scanned'] / mib:.0f} MiB; "
                   f"{totals['unreadable'] / mib:.0f} MiB unreadable ({reasons})"),
        "scanned_bytes": totals["scanned"],
        "unreadable_bytes": totals["unreadable"],
        "by_reason": dict(totals["by_reason"]),
    }


class MemoryScanner:
    def __init__(
        self,
        read: Callable[[int, int], bytes],
        regions: Iterable[Region],
        parsers: Optional[Sequence[object]] = None,
        chunk_size: int = 8 * 1024 * 1024,
        overlap: int = 1 * 1024 * 1024,
        max_region: int = 512 * 1024 * 1024,
        max_scan: int = 2 * 1024 * 1024 * 1024,
        include_shared: bool = False,
        redact: bool = True,
        all_calls: bool = False,
    ):
        if chunk_size < 1 or overlap < 0 or overlap >= chunk_size:
            raise ValueError("require chunk_size > overlap >= 0")
        if max_scan < 0:
            raise ValueError("max_scan must be non-negative")
        self.read, self.regions = read, list(regions)
        self.parsers = list(parsers or (cdp, playwright, cdp.responses, mcp))
        self.chunk_size, self.overlap = chunk_size, overlap
        # Kept as a diagnostic threshold for compatibility; it never suppresses scanning.
        self.max_region, self.max_scan = max_region, max_scan
        self.include_shared, self.redact, self.all_calls = include_shared, redact, all_calls
        self.stats = {}

    def scan(self) -> Iterator[Hit]:
        parser_names = {parser: (getattr(parser, "NAME", None) or parser.__name__.rsplit(".", 1)[-1]) for parser in self.parsers}
        self.stats = {
            "regions_scanned": 0,
            "regions_over_max_region": 0,
            "regions_skipped_shared": 0,
            "regions_skipped_invalid": 0,
            "bytes_scanned": 0,
            "bytes_skipped_invalid": 0,
            "bytes_skipped_shared": 0,
            "bytes_skipped_over_budget": 0,
            "bytes_read_errors": 0,
            "bytes_unreadable_by_reason": {},
            "bytes_empty_reads": 0,
            "finder_errors": 0,
            "finder_errors_by_parser": {name: 0 for name in parser_names.values()},
            "parser_errors": 0,
            "candidate_anchors": {name: 0 for name in parser_names.values()},
            "rejected_candidates": {name: 0 for name in parser_names.values()},
            "hits_by_parser": {name: 0 for name in parser_names.values()},
            "hits": 0,
        }
        for region in self.regions:
            if region.size <= 0:
                self.stats["regions_skipped_invalid"] += 1
                continue
            if not region.private and not self.include_shared:
                self.stats["regions_skipped_shared"] += 1
                self.stats["bytes_skipped_shared"] += region.size
                continue
            self.stats["regions_scanned"] += 1
            if region.size > self.max_region:
                self.stats["regions_over_max_region"] += 1
            budget = min(region.size, self.max_scan)
            self.stats["bytes_skipped_over_budget"] += region.size - budget
            seen = set()
            step = self.chunk_size - self.overlap
            rel = 0
            covered_until = 0
            while rel < budget and covered_until < budget:
                length = min(self.chunk_size, region.size - rel, budget - rel)
                if length <= 0:
                    break
                try:
                    data = self.read(region.start + rel, length)
                except Exception as exc:
                    self.stats["bytes_read_errors"] += length
                    reason = classify_unreadable(exc)
                    by_reason = self.stats["bytes_unreadable_by_reason"]
                    by_reason[reason] = by_reason.get(reason, 0) + length
                    data = None
                if data is None or not isinstance(data, bytes) or not data:
                    if isinstance(data, bytes):
                        self.stats["bytes_empty_reads"] += length
                    rel += step
                    continue
                actual_len = min(len(data), length)
                newly_covered = max(0, min(rel + actual_len, budget) - max(rel, covered_until))
                self.stats["bytes_scanned"] += newly_covered
                covered_until = max(covered_until, rel + actual_len)
                chunk_base = region.start + rel
                # .NET/Java/PowerShell heaps store messages as UTF-16LE;
                # collapse those chunks to an ASCII workspace with a map back
                # to source offsets, so every anchor and the JSON recovery
                # walk see one representation.
                map_src = None
                phase = _looks_utf16le(data)
                if phase >= 0:
                    body_len = (len(data) - phase) // 2 * 2
                    data = _expand_utf16le(data, phase)
                    map_src = _utf16_map(phase, body_len)
                # Keep backward recovery consistent with the JSON length cap.
                finder = JsonObjectFinder(data, max_back=1 * 1024 * 1024, max_len=1 * 1024 * 1024)
                playwright_ranges = []
                parsers = sorted(self.parsers, key=lambda parser: 0 if parser is playwright else 1)
                for parser in parsers:
                    parser_name = parser_names[parser]
                    matches = {}
                    for match in parser.ANCHOR.finditer(data):
                        matches[(match.start(), match.end())] = match
                    evaded = getattr(parser, "ANCHOR_EVADED", None)
                    if evaded is not None:
                        for match in anchors.evaded_matches(evaded, data):
                            matches.setdefault((match.start(), match.end()), match)
                    for match in sorted(matches.values(), key=lambda item: item.start()):
                        self.stats["candidate_anchors"][parser_name] += 1
                        try:
                            found = finder.find(match.start(), levels=parser.LEVELS)
                        except (ValueError, TypeError, RecursionError):
                            self.stats["finder_errors"] += 1
                            self.stats["finder_errors_by_parser"][parser_name] += 1
                            continue
                        if not found:
                            self.stats["rejected_candidates"][parser_name] += 1
                            continue
                        start, end, obj = found
                        absolute_start = chunk_base + (map_src(start) if map_src is not None else start)
                        if parser is playwright:
                            metadata = obj.get("metadata") if isinstance(obj, dict) else None
                            if isinstance(metadata, dict) and isinstance(metadata.get("apiName"), str):
                                playwright_ranges.append((start, end))
                        try:
                            if parser is playwright:
                                action = parser.parse(obj, redact=self.redact, all_calls=self.all_calls)
                            else:
                                if any(left <= match.start() < right for left, right in playwright_ranges):
                                    self.stats["rejected_candidates"][parser_name] += 1
                                    continue
                                action = parser.parse(obj, redact=self.redact)
                        except Exception:
                            self.stats["parser_errors"] += 1
                            continue
                        if action is None:
                            self.stats["rejected_candidates"][parser_name] += 1
                            continue
                        if absolute_start in seen:
                            continue
                        seen.add(absolute_start)
                        self.stats["hits"] += 1
                        self.stats["hits_by_parser"][parser_name] += 1
                        yield Hit(absolute_start, action, region)
                rel += step
