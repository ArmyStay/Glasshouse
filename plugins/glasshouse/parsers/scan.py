"""Chunked scanner for process-memory regions."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Iterable, Iterator, Optional, Sequence

from .jsonstream import JsonObjectFinder
from .model import Action
from . import cdp, playwright


@dataclass(frozen=True)
class Region:
    start: int
    size: int
    private: bool = True
    path: str = ""


@dataclass
class Hit:
    # Absolute address of the opening brace of the recovered JSON message.
    offset: int
    action: Action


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
        self.parsers = list(parsers or (cdp, playwright))
        self.chunk_size, self.overlap = chunk_size, overlap
        # Kept as a diagnostic threshold for compatibility; it never suppresses scanning.
        self.max_region, self.max_scan = max_region, max_scan
        self.include_shared, self.redact, self.all_calls = include_shared, redact, all_calls
        self.stats = {}

    def scan(self) -> Iterator[Hit]:
        parser_names = {parser: getattr(parser, "NAME", parser.__name__.rsplit(".", 1)[-1]) for parser in self.parsers}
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
                except Exception:
                    self.stats["bytes_read_errors"] += length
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
                # Keep backward recovery consistent with the JSON length cap.
                finder = JsonObjectFinder(data, max_back=1 * 1024 * 1024, max_len=1 * 1024 * 1024)
                playwright_ranges = []
                parsers = sorted(self.parsers, key=lambda parser: 0 if parser is playwright else 1)
                for parser in parsers:
                    parser_name = parser_names[parser]
                    for match in parser.ANCHOR.finditer(data):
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
                        absolute_start = region.start + rel + start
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
                        yield Hit(absolute_start, action)
                rel += step
                next_rel = rel + step
