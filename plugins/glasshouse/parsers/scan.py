"""Chunked scanner for process-memory regions."""
from __future__ import annotations

from dataclasses import dataclass
from itertools import islice
import json
from typing import Callable, Iterable, Iterator, List, Optional, Sequence, Tuple

from .jsonstream import JsonObjectFinder
from .model import Action
from . import anchors, bidi, cdp, mcp, playwright, pw_lifecycle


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
        if stats.get("truncated_regions"):
            totals["truncated_regions"] = totals.get("truncated_regions", 0) + int(stats["truncated_regions"])
        if stats.get("anchor_budget_exhausted"):
            totals["anchor_budget_exhausted"] = True
        if stats.get("bytes_unscanned_after_anchor_budget"):
            totals["bytes_unscanned_after_anchor_budget"] = (
                totals.get("bytes_unscanned_after_anchor_budget", 0)
                + int(stats["bytes_unscanned_after_anchor_budget"])
            )
        for reason, count in (stats.get("bytes_unreadable_by_reason") or {}).items():
            totals["by_reason"][reason] = totals["by_reason"].get(reason, 0) + int(count)
        reserved = int(stats.get("bytes_reserved_uncommitted", 0) or 0)
        if reserved:
            # Reserved-but-uncommitted address space (zero VAD commit charge)
            # cannot hold data: report it apart from every unreadable bucket.
            totals["reserved_uncommitted"] = totals.get("reserved_uncommitted", 0) + reserved
    totals["unreadable"] = sum(count for reason, count in totals["by_reason"].items()
                               if reason != "mapping_gap_unknown")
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
                        for name, count in sorted(totals["by_reason"].items())
                        if name != "mapping_gap_unknown") or "no classified unreadable pages"
    gap = totals["by_reason"].get("mapping_gap_unknown", 0)
    reserved = totals.get("reserved_uncommitted", 0)
    return {
        "detail": (f"scanned {totals['scanned'] / mib:.0f} MiB; "
                   f"{totals['unreadable'] / mib:.0f} MiB unreadable ({reasons})"
                   + (f"; {gap / mib:.0f} MiB unclassified mapping gaps (may include reserved space)" if gap else "")
                   + (f"; {reserved / mib:.0f} MiB reserved but never committed (cannot contain data)" if reserved else "")
                   + (f"; scan truncated in {totals['truncated_regions']} region(s)" if totals.get("truncated_regions") else "")
                   + (f"; {totals['bytes_unscanned_after_anchor_budget'] / mib:.0f} MiB unparsed after the per-parser anchor budget"
                      if totals.get("bytes_unscanned_after_anchor_budget") else "")),
        "scanned_bytes": totals["scanned"],
        "anchor_budget_exhausted": bool(totals.get("anchor_budget_exhausted", False)),
        "bytes_unscanned_after_anchor_budget": totals.get("bytes_unscanned_after_anchor_budget", 0),
        "unreadable_bytes": totals["unreadable"],
        "reserved_uncommitted_bytes": totals.get("reserved_uncommitted", 0),
        "by_reason": dict(totals["by_reason"]),
        "truncated_regions": totals.get("truncated_regions", 0),
        "vad_commit_charge_bytes": sum(int(x.get("vad_commit_charge_bytes", 0)) for x in stats),
        "vad_commit_unknown_vads": sum(int(x.get("vad_commit_unknown_vads", 0)) for x in stats),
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
        anchor_budget: int = 1024,
    ):
        if chunk_size < 1 or overlap < 0 or overlap >= chunk_size:
            raise ValueError("require chunk_size > overlap >= 0")
        if max_scan < 0:
            raise ValueError("max_scan must be non-negative")
        if anchor_budget < 1:
            raise ValueError("anchor_budget must be positive")
        self.read, self.regions = read, list(regions)
        self.parsers = list(parsers or (cdp, playwright, pw_lifecycle, bidi, cdp.responses, mcp))
        self.chunk_size, self.overlap = chunk_size, overlap
        # Kept as a diagnostic threshold for compatibility; it never suppresses scanning.
        self.max_region, self.max_scan = max_region, max_scan
        self.include_shared, self.redact, self.all_calls = include_shared, redact, all_calls
        # Per parser and per region: a spray of one parser's anchors (page
        # text full of "apiName") cannot starve the other parsers.
        self.anchor_budget = anchor_budget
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
            "anchors_dropped_by_parser": {name: 0 for name in parser_names.values()},
            "rejected_candidates": {name: 0 for name in parser_names.values()},
            "hits_by_parser": {name: 0 for name in parser_names.values()},
            "hits": 0,
            "anchor_limit_reached": False,
            "anchor_budget_exhausted": False,
            "bytes_unscanned_after_anchor_budget": 0,
            "resume_offsets": [],
            "truncated_regions": 0,
            "tail_window_scanned": False,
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
            region_truncated = False
            remaining_anchors = {name: self.anchor_budget for name in parser_names.values()}
            step = self.chunk_size - self.overlap
            # A budget smaller than the region used to scan only the head.  On
            # a browser renderer the V8 cage is a multi-gigabyte reservation,
            # so the tail is where recent evidence often lives: split the
            # budget between the head and the tail instead.
            if budget < region.size:
                head_end = budget // 2
                windows = [(0, head_end), (region.size - (budget - head_end), region.size)]
                self.stats["tail_window_scanned"] = True
            else:
                windows = [(0, budget)]
            positions = []
            for window_index, (window_start, window_end) in enumerate(windows):
                cursor = window_start
                while cursor < window_end:
                    length = min(self.chunk_size, region.size - cursor, window_end - cursor)
                    if length <= 0:
                        break
                    positions.append((cursor, length, window_end, window_index))
                    cursor += step
            covered_until = 0
            active_window = -1
            skipped_window = -1
            for rel, length, window_end, window_index in positions:
                if window_index != active_window:
                    active_window = window_index
                    # Each window gets its own parse budget: a dense head must
                    # not make the tail unreachable exactly where it matters.
                    remaining_anchors = {name: self.anchor_budget for name in parser_names.values()}
                if window_index == skipped_window:
                    continue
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
                    continue
                actual_len = min(len(data), length)
                newly_covered = max(0, min(rel + actual_len, window_end) - max(rel, covered_until))
                self.stats["bytes_scanned"] += newly_covered
                covered_until = max(covered_until, rel + actual_len)
                chunk_base = region.start + rel
                # Scan UTF-8 and local UTF-16LE workspaces independently. A
                # mixed heap cannot be classified by sampling its first page.
                data_utf16 = data
                workspaces = [(data, 0, None)]
                markers = (b'"\x00m\x00e\x00t\x00h\x00o\x00d\x00"\x00',
                           b'"\x00a\x00p\x00i\x00N\x00a\x00m\x00e\x00"\x00')
                spans = []
                for marker in markers:
                    offset = 0
                    while len(spans) < 4096:
                        pos = data.find(marker, offset)
                        if pos < 0:
                            break
                        # Preserve UTF-16 alignment even for odd-address strings.
                        lo = max(pos % 2, pos - 2 * 1024 * 1024)
                        lo += (pos - lo) % 2
                        hi = min(len(data), pos + 2 * 1024 * 1024)
                        spans.append((lo, hi, pos % 2))
                        offset = pos + len(marker)
                    if len(spans) >= 4096:
                        self.stats["anchor_limit_reached"] = True
                        break
                # Merge overlapping windows of the same phase.
                merged = []
                for lo, hi, phase in sorted(spans, key=lambda span: (span[2], span[0])):
                    if merged and phase == merged[-1][2] and lo <= merged[-1][1]:
                        merged[-1] = (merged[-1][0], max(hi, merged[-1][1]), phase)
                    else:
                        merged.append((lo, hi, phase))
                # ``parity`` only groups windows; it is not re-applied here.
                # The span start is already aligned to the marker's phase
                # (``lo += (pos - lo) % 2`` above), so inside ``raw`` the first
                # code unit is at index 0 and the expansion phase is 0.
                for lo, hi, _parity in merged:
                    raw = data[lo:hi]
                    workspaces.append((_expand_utf16le(raw, 0), lo, _utf16_map(0, len(raw) // 2 * 2)))
                for data, workspace_base, map_src in workspaces:
                    # Keep backward recovery consistent with the JSON length cap.
                    finder = JsonObjectFinder(data, max_back=1 * 1024 * 1024, max_len=1 * 1024 * 1024)
                    playwright_ranges = []
                    parsers = sorted(self.parsers, key=lambda parser: 0 if parser is playwright else 1)
                    for parser in parsers:
                        parser_name = parser_names[parser]
                        if remaining_anchors[parser_name] <= 0:
                            continue
                        matches = {}
                        attempted_here = 0
                        for match in islice(parser.ANCHOR.finditer(data), remaining_anchors[parser_name] + 1):
                            matches[(match.start(), match.end())] = match
                        evaded = getattr(parser, "ANCHOR_EVADED", None)
                        if evaded is not None:
                            for match in islice(anchors.evaded_matches(evaded, data), remaining_anchors[parser_name] + 1):
                                matches.setdefault((match.start(), match.end()), match)
                        for match in sorted(matches.values(), key=lambda item: item.start()):
                            if remaining_anchors[parser_name] <= 0:
                                break
                            remaining_anchors[parser_name] -= 1
                            attempted_here += 1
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
                            if map_src is not None:
                                # The workspace uses placeholders for non-ASCII
                                # code units. Re-decode the original JSON so
                                # evidence retains Unicode rather than "?".
                                try:
                                    original = data_utf16[workspace_base + map_src(start):workspace_base + map_src(end)]
                                    obj = json.loads(original.decode("utf-16le"))
                                except (UnicodeError, ValueError):
                                    self.stats["rejected_candidates"][parser_name] += 1
                                    continue
                            absolute_start = chunk_base + workspace_base + (map_src(start) if map_src is not None else start)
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
                        if remaining_anchors[parser_name] <= 0:
                            # Count the anchors the budget refused in this
                            # workspace (a lower bound: earlier workspaces are
                            # not re-counted) so a cut-off is never silent.
                            total = sum(1 for _ in islice(parser.ANCHOR.finditer(data), 20001))
                            self.stats["anchors_dropped_by_parser"][parser_name] += max(0, total - attempted_here)
                            self.stats["anchor_budget_exhausted"] = True
                            self.stats["anchor_limit_reached"] = True
                            if not region_truncated:
                                self.stats["truncated_regions"] += 1
                                region_truncated = True
                if not any(remaining_anchors.values()):
                    # Every parser has spent this window's parse budget.  Stop
                    # reading the window, record where scanning stopped, and
                    # let the next window (the tail) start with a fresh budget.
                    self.stats["bytes_unscanned_after_anchor_budget"] += max(0, window_end - covered_until)
                    self.stats["resume_offsets"].append(region.start + covered_until)
                    skipped_window = window_index
                    continue
