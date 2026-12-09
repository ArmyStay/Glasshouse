"""Locate planted canary content via salted hashes, without reporting it.

Lab-validation helper: the lab plants a canary (a dummy marker typed into a
test page) and the analyst verifies that Glasshouse's scans covered the
memory that held it — without the plaintext appearing in the command line or
the report.  Matching decides equality by **salted SHA-256 digests**
(salt-prefixed); outputs carry only digests, lengths and offsets.

A short plaintext prefix is used as a performance index to find candidate
windows; equality is decided by comparing salted digests, and only digests
are ever recorded.  The salt is printed with the run (it defaults to random
per run, or ``--canary-salt`` pins it) so anyone holding the canary file can
re-derive the digests and verify a report offline.

**The salt is published with the report, so the canary must be
high-entropy** (a GUID or long random string): for a guessable canary, an
offline dictionary attack against the published digests recovers the
plaintext.  Plaintext is never *written*; "unrecoverable" only holds for
canaries a human could not guess.  Generate one with the lab script's
canary option rather than inventing a phrase.

Both UTF-8 and UTF-16LE encodings of each form are searched: typed content
lands in JSON (UTF-8) and in some browser buffers as UTF-16.  Forms shorter
than :data:`MIN_FORM` characters and forms beyond :data:`MAX_FORMS` are
dropped **with a warning** (a dropped form silently matches nothing).
"""
from __future__ import annotations

import hashlib
import logging
import secrets
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)

#: Forms shorter than this are ignored (noise, not canaries).
MIN_FORM = 8

#: Maximum distinct candidate strings matched (the encoding variants of each
#: form are extra).  Bounds work on pathological canary files.
MAX_FORMS = 256

#: Plaintext bytes used as the candidate-window index.
_PREFIX = 4


class CanaryMatcher:
    """Match canary forms by salted digest; never expose the plaintext."""

    def __init__(self, forms: Dict[bytes, Tuple[str, str]], salt: bytes) -> None:
        self._salt = salt
        # form bytes -> (digest hex, encoding label)
        self._forms: Dict[bytes, Tuple[str, str]] = dict(forms)
        # one hash per (window length) is enough: digest -> encoding label
        self._digest_encoding: Dict[str, str] = {}
        self._targets: Dict[int, Set[str]] = {}
        # prefix bytes -> window lengths worth hashing at that prefix
        self._prefix_lengths: Dict[bytes, Set[int]] = {}
        for form, (digest, encoding) in self._forms.items():
            if len(form) < MIN_FORM:
                continue
            self._digest_encoding[digest] = encoding
            self._targets.setdefault(len(form), set()).add(digest)
            self._prefix_lengths.setdefault(form[:_PREFIX], set()).add(len(form))
        self.dropped_short = 0
        self.dropped_over_cap = 0

    # ------------------------------------------------------------------ build

    @classmethod
    def from_text(cls, text: str, salt: Optional[bytes] = None) -> "CanaryMatcher":
        salt = salt if salt is not None else secrets.token_bytes(32)
        candidates = [text.strip()] + [line.strip() for line in text.splitlines()] + text.split()
        forms: Dict[bytes, Tuple[str, str]] = {}
        dropped_short = 0
        dropped_over_cap = 0
        seen_candidates: Set[str] = set()
        kept_candidates: Set[str] = set()
        for candidate in candidates:
            if not candidate or candidate in seen_candidates:
                continue
            seen_candidates.add(candidate)
            if len(candidate) < MIN_FORM:
                dropped_short += 1
                logger.warning("canary form dropped (len=%d < %d): too short to match reliably",
                               len(candidate), MIN_FORM)
                continue
            if len(kept_candidates) >= MAX_FORMS:
                dropped_over_cap += 1
                continue
            kept_candidates.add(candidate)
            for raw, label in ((candidate.encode("utf-8"), "utf-8"),
                               (candidate.encode("utf-16-le"), "utf-16le")):
                forms[raw] = (hashlib.sha256(salt + raw).hexdigest(), label)
        if dropped_over_cap:
            logger.warning("canary forms capped at %d: %d dropped (dropped forms will match nothing)",
                           MAX_FORMS, dropped_over_cap)
        matcher = cls(forms, salt)
        matcher.dropped_short = dropped_short
        matcher.dropped_over_cap = dropped_over_cap
        return matcher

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
        the matched bytes.  Each (offset, length) window is hashed once no
        matter how many forms share its prefix.
        """
        matches: List[Tuple[int, int, str, str]] = []
        seen: Set[Tuple[int, int]] = set()
        for prefix, lengths in self._prefix_lengths.items():
            index = chunk.find(prefix)
            while index >= 0:
                for length in lengths:
                    if (index, length) in seen:
                        continue
                    window = chunk[index:index + length]
                    if len(window) != length:
                        continue
                    seen.add((index, length))
                    digest = hashlib.sha256(self._salt + window).hexdigest()
                    if digest in self._targets.get(length, ()):
                        matches.append((base_offset + index, length, digest,
                                        self._digest_encoding[digest]))
                index = chunk.find(prefix, index + 1)
        matches.sort()
        return matches

    def scan_regions(self, read, regions, chunk_size: int = 1 << 20,
                     max_bytes: Optional[int] = None) -> List[Tuple[int, int, str, str, object]]:
        """Scan regions for canary forms.

        Returns (offset, form_length, digest_hex, encoding, region) tuples,
        each window reported once: chunks overlap by ``max_form - 1`` bytes so
        a form straddling a boundary is still found, and matches already seen
        are deduplicated.  ``max_bytes`` caps prefilter bytes examined per
        call; skipped bytes are reported by the caller as scanner stats.
        """
        results: List[Tuple[int, int, str, str, object]] = []
        seen: Set[Tuple[int, int, str]] = set()
        examined = 0
        max_form = max((length for lengths in self._prefix_lengths.values() for length in lengths), default=0)
        overlap = max_form - 1 if max_form else 0
        for region in regions:
            position = region.start
            end = region.start + region.size
            while position < end:
                if max_bytes is not None and examined >= max_bytes:
                    return results
                # A window can never be shorter than a form: read at least
                # one whole form even when chunk_size is tiny.
                want = min(max(chunk_size, max_form), end - position)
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
                    key = (offset, length, digest)
                    if key in seen:
                        continue
                    seen.add(key)
                    results.append((offset, length, digest, encoding, region))
                if position + len(data) >= end:
                    break
                # Advance past everything scanned except the overlap band,
                # where the next chunk continues; matches in the band are
                # deduplicated above.
                position += max(1, len(data) - overlap)
        return results
