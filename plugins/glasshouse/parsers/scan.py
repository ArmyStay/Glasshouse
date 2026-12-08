"""Chunked scanner for private process-memory regions."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Callable, Iterable, Iterator, List, Optional, Sequence, Tuple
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
    offset: int
    action: Action

@dataclass(frozen=True)
class _Parser:
    module: object
    name: str

class MemoryScanner:
    def __init__(self, read: Callable[[int, int], bytes], regions: Iterable[Region], parsers: Optional[Sequence[object]] = None,
                 chunk_size: int = 8 * 1024 * 1024, overlap: int = 256 * 1024, max_region: int = 512 * 1024 * 1024, include_shared: bool = False,
                 redact: bool = True, all_calls: bool = False):
        if chunk_size < 1 or overlap < 0 or overlap >= chunk_size: raise ValueError("require chunk_size > overlap >= 0")
        self.read, self.regions = read, list(regions)
        self.parsers = list(parsers or (cdp, playwright))
        self.chunk_size, self.overlap, self.max_region = chunk_size, overlap, max_region
        self.include_shared, self.redact, self.all_calls = include_shared, redact, all_calls

    def scan(self) -> Iterator[Hit]:
        for region in self.regions:
            if region.size <= 0 or region.size > self.max_region or (not region.private and not self.include_shared): continue
            seen = set()
            step = self.chunk_size - self.overlap
            for rel in range(0, region.size, step):
                length = min(self.chunk_size, region.size - rel)
                try: data = self.read(region.start + rel, length)
                except Exception: continue
                if not isinstance(data, bytes) or not data: continue
                finder = JsonObjectFinder(data)
                for parser in self.parsers:
                    for match in parser.ANCHOR.finditer(data):
                        try: found = finder.find(match.start(), levels=parser.LEVELS)
                        except (ValueError, TypeError, RecursionError): continue
                        if not found: continue
                        start, end, obj = found
                        absolute = region.start + rel + start
                        if absolute in seen: continue
                        seen.add(absolute)
                        try: action = parser.parse(obj, redact=self.redact, all_calls=self.all_calls) if parser is playwright else parser.parse(obj, redact=self.redact)
                        except (ValueError, TypeError, KeyError, AttributeError): continue
                        if action is not None: yield Hit(region.start + rel + match.start(), action)
