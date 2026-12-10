"""Content triage with YARA — triage signal only, never protocol evidence.

A YARA hit says "bytes worth a closer look live here".  It does not prove an
action happened, who performed it, or what a controller intended.  Glasshouse
therefore treats YARA matches as **content triage only**:

* they are emitted as ``content_triage`` rows carrying the explicit
  ``triage_only_not_evidence`` flag at Risk.info,
* a recovered protocol action whose region also matched triage rules gets a
  ``yara_content_corroborated`` flag (provenance, not a new finding),
* nothing about candidate selection or risk scoring trusts a rule hit alone.

This is a convenience wrapper over the same regions the scanner reads; for
general-purpose scanning Volatility's ``windows.vadyarascan`` already exists
and is the better tool.  Rule matching needs the ``yara`` package (yara-python)
only when ``--yara-file`` is used; tests inject a duck-typed matcher instead.

Chunk boundaries overlap so a match straddling one is not lost (matches up to
``overlap`` bytes long), matches are deduplicated across chunks, each match()
call gets a timeout, and failures are **counted** (:attr:`YaraTriage.errors`)
— a failed or timed-out scan must never look like "no hits".
"""
from __future__ import annotations

from typing import Iterable, List, Optional, Tuple


def _instance_offsets(match) -> Iterable[int]:
    """Offsets of one yara match, tolerating old and new yara-python APIs."""
    for entry in getattr(match, "strings", ()) or ():
        instances = getattr(entry, "instances", None)
        if instances is not None:  # yara-python >= 4.3
            for instance in instances:
                yield int(instance.offset)
        else:  # older API: (offset, identifier, data) tuples
            yield int(entry[0])


class YaraTriage:
    """Duck-typed YARA triage over memory regions."""

    def __init__(self, matcher, source_label: str = "yara", timeout: int = 30) -> None:
        self._matcher = matcher
        self.source_label = source_label
        self.timeout = timeout
        self.errors = 0

    @classmethod
    def from_file(cls, path: str) -> "YaraTriage":
        try:
            import yara
        except ImportError as exc:  # pragma: no cover - depends on environment
            raise RuntimeError("--yara-file requires the yara-python package (pip install yara-python)") from exc
        return cls(yara.compile(filepath=path), source_label=path)

    @classmethod
    def from_source(cls, source: str) -> "YaraTriage":
        try:
            import yara
        except ImportError as exc:  # pragma: no cover - depends on environment
            raise RuntimeError("--yara-rule requires the yara-python package (pip install yara-python)") from exc
        return cls(yara.compile(source=source), source_label="inline-rule")

    def triage_chunk(self, chunk: bytes, base_offset: int) -> List[Tuple[int, str]]:
        """Return (offset, rule_name) triage hits inside one chunk."""
        hits: List[Tuple[int, str]] = []
        try:
            try:
                matches = self._matcher.match(data=chunk, timeout=self.timeout)
            except TypeError:
                # matchers without a timeout parameter
                matches = self._matcher.match(data=chunk)
        except Exception:
            self.errors += 1
            return hits
        for match in matches or ():
            rule = str(getattr(match, "rule", "unnamed"))
            for offset in _instance_offsets(match):
                hits.append((base_offset + offset, rule))
        hits.sort()
        return hits

    def triage_regions(self, read, regions, chunk_size: int = 1 << 20,
                       max_bytes: Optional[int] = None,
                       overlap: int = 1 << 16) -> List[Tuple[int, str, object]]:
        """Triage regions; returns (offset, rule_name, region) tuples.

        Chunks overlap by ``overlap`` bytes so matches straddling a boundary
        are found; duplicate (offset, rule) hits from the overlap are dropped.
        The overlap is clamped below the chunk size so tiny chunks still make
        progress (a 64 KiB overlap with a 110-byte chunk must not stall).
        """
        overlap = min(overlap, max(0, chunk_size - 1))
        results: List[Tuple[int, str, object]] = []
        seen: set = set()
        examined = 0
        for region in regions:
            position = region.start
            end = region.start + region.size
            while position < end:
                if max_bytes is not None and examined >= max_bytes:
                    return results
                want = min(chunk_size, end - position)
                if max_bytes is not None:
                    want = min(want, max_bytes - examined)
                if want <= 0:
                    return results
                try:
                    data = read(position, want)
                except Exception:
                    data = b""
                if not data:
                    position += want
                    continue
                examined += len(data)
                for offset, rule in self.triage_chunk(data, position):
                    if (offset, rule) in seen:
                        continue
                    seen.add((offset, rule))
                    results.append((offset, rule, region))
                if position + len(data) >= end:
                    break
                # Always make progress: a short read must not stall the scan.
                position += max(1, len(data) - overlap)
        return results
