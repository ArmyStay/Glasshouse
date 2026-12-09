"""Content triage with YARA — triage signal only, never protocol evidence.

A YARA hit says "bytes worth a closer look live here".  It does not prove an
action happened, who performed it, or what a controller intended.  Glasshouse
therefore treats YARA matches as **content triage only**:

* they are emitted as ``content_triage`` rows carrying the explicit
  ``triage_only_not_evidence`` flag at Risk.info,
* a recovered protocol action whose region also matched triage rules gets a
  ``yara_content_corroborated`` flag (provenance, not a new finding),
* nothing about candidate selection or risk scoring trusts a rule hit alone.

Rule matching runs over the same process regions the scanner reads, in the
spirit of Volatility's ``windows.vadyarascan``.  The ``yara`` package
(yara-python) is only needed when ``--yara-file`` is used; tests inject a
duck-typed matcher instead.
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

    def __init__(self, matcher, source_label: str = "yara") -> None:
        self._matcher = matcher
        self.source_label = source_label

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
            matches = self._matcher.match(data=chunk)
        except Exception:
            return hits
        for match in matches or ():
            rule = str(getattr(match, "rule", "unnamed"))
            for offset in _instance_offsets(match):
                hits.append((base_offset + offset, rule))
        hits.sort()
        return hits

    def triage_regions(self, read, regions, chunk_size: int = 1 << 20,
                       max_bytes: Optional[int] = None) -> List[Tuple[int, str, object]]:
        """Triage regions; returns (offset, rule_name, region) tuples."""
        results: List[Tuple[int, str, object]] = []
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
                    results.append((offset, rule, region))
                position += len(data)
        return results
