"""Chunked scanner for private process-memory regions."""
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
        include_shared: bool = False,
        redact: bool = True,
        all_calls: bool = False,
    ):
        if chunk_size < 1 or overlap < 0 or overlap >= chunk_size:
            raise ValueError("require chunk_size > overlap >= 0")
        self.read, self.regions = read, list(regions)
        self.parsers = list(parsers or (cdp, playwright))
        self.chunk_size, self.overlap, self.max_region = chunk_size, overlap, max_region
        self.include_shared, self.redact, self.all_calls = include_shared, redact, all_calls
        self.stats = {}

    def scan(self) -> Iterator[Hit]:
        self.stats = {"regions_scanned": 0, "regions_skipped_large": 0, "regions_skipped_shared": 0,
                      "read_errors": 0, "empty_reads": 0, "finder_errors": 0, "parser_errors": 0, "hits": 0}
        for region in self.regions:
            if region.size <= 0:
                continue
            if region.size > self.max_region:
                self.stats["regions_skipped_large"] += 1
                continue
            if not region.private and not self.include_shared:
                self.stats["regions_skipped_shared"] += 1
                continue
            self.stats["regions_scanned"] += 1
            seen = set()
            step = self.chunk_size - self.overlap
            for rel in range(0, region.size, step):
                length = min(self.chunk_size, region.size - rel)
                try:
                    data = self.read(region.start + rel, length)
                except Exception:
                    self.stats["read_errors"] += 1
                    continue
                if not isinstance(data, bytes) or not data:
                    self.stats["empty_reads"] += 1
                    continue
                # Keep backward recovery consistent with the JSON length cap.
                finder = JsonObjectFinder(data, max_back=1 * 1024 * 1024, max_len=1 * 1024 * 1024)

                # Playwright frames can contain a CDP-shaped object under
                # params. Parse Playwright parents first, then avoid counting
                # their nested payload as a second, standalone CDP event.
                playwright_ranges = []
                parsers = sorted(self.parsers, key=lambda parser: 0 if parser is playwright else 1)
                for parser in parsers:
                    for match in parser.ANCHOR.finditer(data):
                        try:
                            found = finder.find(match.start(), levels=parser.LEVELS)
                        except (ValueError, TypeError, RecursionError):
                            self.stats["finder_errors"] += 1
                            continue
                        if not found:
                            continue
                        start, end, obj = found
                        absolute_start = region.start + rel + start
                        if parser is playwright:
                            metadata = obj.get("metadata") if isinstance(obj, dict) else None
                            if isinstance(metadata, dict) and isinstance(metadata.get("apiName"), str):
                                playwright_ranges.append((start, end))
                        # Only actual parse hits participate in duplicate suppression.
                        try:
                            if parser is playwright:
                                action = parser.parse(obj, redact=self.redact, all_calls=self.all_calls)
                            else:
                                if any(left <= match.start() < right for left, right in playwright_ranges):
                                    continue
                                action = parser.parse(obj, redact=self.redact)
                        except Exception:
                            self.stats["parser_errors"] += 1
                            continue
                        if action is None or absolute_start in seen:
                            continue
                        seen.add(absolute_start)
                        self.stats["hits"] += 1
                        yield Hit(absolute_start, action)
