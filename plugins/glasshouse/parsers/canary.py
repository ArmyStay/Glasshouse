"""Locate planted canary content via salted hashes, without reporting it.

The lab plants a canary (a dummy marker typed into a test page).  An analyst
wants to verify that Glasshouse's scans cover the memory that held it — but
neither the command line, nor the report, nor the JSONL should carry the
plaintext.  ``--canary-file`` takes the canary from a file; matching decides
equality by **salted SHA-256 digests** (salt-prefixed), and outputs carry only
digests, lengths and offsets.

A short plaintext prefix is used as a performance index to find candidate
windows; equality is decided by comparing salted digests, and only digests
are ever recorded.  The salt is printed with the run (it defaults to random
per run, or ``--canary-salt`` pins it) so anyone holding the canary file can
re-derive the digests and verify a report offline.

Both UTF-8 and UTF-16LE encodings of each form are searched: typed content
lands in JSON (UTF-8) and in some browser buffers as UTF-16.
"""
from __future__ import annotations

import hashlib
import secrets
from pathlib import Path
from typing import Dict, List, Optional, Tuple

#: Forms shorter than this are ignored (noise, not canaries).
MIN_FORM = 8

#: Plaintext bytes used as the candidate-window index.
_PREFIX = 4


class CanaryMatcher:
    """Match canary forms by salted digest; never expose the plaintext."""

    def __init__(self, forms: Dict[bytes, Tuple[str, str]], salt: bytes) -> None:
        self._salt = salt
        # form bytes -> (digest hex, encoding label); iteration order fixed.
        self._forms: Dict[bytes, Tuple[str, str]] = dict(forms)
        self._by_prefix: List[Tuple[bytes, int, str, str]] = []
        for form, (digest, encoding) in self._forms.items():
            if len(form) >= MIN_FORM:
                self._by_prefix.append((form[:_PREFIX], len(form), digest, encoding))

    # ------------------------------------------------------------------ build

    @classmethod
    def from_text(cls, text: str, salt: Optional[bytes] = None) -> "CanaryMatcher":
        salt = salt if salt is not None else secrets.token_bytes(32)
        candidates = [text.strip()] + [line.strip() for line in text.splitlines()] + text.split()
        forms: Dict[bytes, Tuple[str, str]] = {}
        for candidate in candidates:
            if len(candidate) < MIN_FORM:
                continue
            for raw, label in ((candidate.encode("utf-8"), "utf-8"),
                               (candidate.encode("utf-16-le"), "utf-16le")):
                forms[raw] = (hashlib.sha256(salt + raw).hexdigest(), label)
        return cls(forms, salt)

    @classmethod
    def from_file(cls, path: str, salt: Optional[bytes] = None) -> "CanaryMatcher":
        return cls.from_text(Path(path).read_text(encoding="utf-8"), salt=salt)

    @property
    def salt(self) -> bytes:
        return self._salt

    @property
    def salt_hex(self) -> str:
        return self._salt.hex()

    @property
    def forms(self) -> Dict[bytes, Tuple[str, str]]:
        return self._forms

    def digest_hex(self, data: bytes) -> str:
        """Salted digest of raw bytes (verification helper)."""
        return hashlib.sha256(self._salt + data).hexdigest()

    # ------------------------------------------------------------------- scan

    def scan_chunk(self, chunk: bytes, base_offset: int) -> List[Tuple[int, int, str, str]]:
        """Return (offset, form_length, digest_hex, encoding) matches in chunk.

        Candidate windows come from a short plaintext prefix index; equality
        is decided by comparing salted digests, not by recording or returning
        the matched bytes.
        """
        matches: List[Tuple[int, int, str, str]] = []
        seen = set()
        for prefix, length, digest, encoding in self._by_prefix:
            index = chunk.find(prefix)
            while index >= 0:
                window = chunk[index:index + length]
                if len(window) == length and (index, length) not in seen:
                    if hashlib.sha256(self._salt + window).hexdigest() == digest:
                        seen.add((index, length))
                        matches.append((base_offset + index, length, digest, encoding))
                index = chunk.find(prefix, index + 1)
        matches.sort()
        return matches

    def scan_regions(self, read, regions, chunk_size: int = 1 << 20,
                     max_bytes: Optional[int] = None) -> List[Tuple[int, int, str, str, object]]:
        """Scan regions for canary forms.

        Returns (offset, form_length, digest_hex, encoding, region) tuples.
        ``max_bytes`` caps prefilter bytes examined per call; skipped bytes
        are reported by the caller as scanner stats.
        """
        results = []
        examined = 0
        max_form = max((length for _p, length, _d, _e in self._by_prefix), default=0)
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
                    position += want  # unreadable gap: step over it
                    continue
                examined += len(data)
                for offset, length, digest, encoding in self.scan_chunk(data, position):
                    results.append((offset, length, digest, encoding, region))
                # Overlap so a form straddling a chunk boundary is still seen.
                step = len(data) - min(max_form - 1, max(0, len(data) - 1))
                position += max(1, step)
        return results
