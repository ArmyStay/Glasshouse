"""Find and decode complete JSON objects embedded in raw memory.

Memory does not hand us message boundaries.  A protocol message is a JSON
object sitting somewhere inside a heap page, usually followed by binary junk,
sometimes preceded by a length prefix.  We only know one thing: an *anchor*
(a short byte pattern such as ``"method":"Page.navigate"``) and its offset.

The job of this module is to grow that anchor into the whole object:

1. walk backwards from the anchor to the ``{`` that opens the object
   (tracking strings and escapes so braces inside strings do not fool us),
2. decode forward with the real JSON decoder, which validates the structure,
3. if that fails, try a few earlier ``{`` bytes as candidate starts.

Step 2 is what keeps false positives away.  A Chrome binary contains every
DevTools method name as a static string, but those strings are not valid
JSON messages and never make it past the decoder.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Optional, Set, Tuple

_DECODER = json.JSONDecoder()

_OPEN = 0x7B  # {
_CLOSE = 0x7D  # }
_QUOTE = 0x22  # "
_BACKSLASH = 0x5C

#: (start_byte, end_byte_estimate, decoded_object)
Result = Tuple[int, int, Any]

_BRACE_RE = re.compile(rb"\{")


class JsonObjectFinder:
    """Locates the JSON object that contains a given byte offset.

    One instance handles one buffer (a chunk of memory).  Results are cached
    per start offset, so several anchors inside the same object decode it once.
    """

    def __init__(
        self,
        data: bytes,
        max_back: int = 1 << 16,
        max_len: int = 1 << 20,
        max_candidates: int = 32,
        max_depth: int = 128,
    ) -> None:
        self._data = data
        self._max_back = max_back
        self._max_len = max_len
        self._max_candidates = max_candidates
        self._max_depth = max_depth
        self._cache: Dict[int, Tuple[int, Any]] = {}
        self._bad: Set[int] = set()

    # ------------------------------------------------------------------ public

    def find(self, pos: int, levels: int = 0) -> Optional[Result]:
        """Return the object containing ``pos``.

        ``levels`` walks outwards: ``levels=1`` returns the object that
        *contains* the innermost one.  Playwright puts its timestamp inside a
        nested ``metadata`` object, so its parser needs ``levels=1``.
        """
        result = self._find_inner(pos)
        for _ in range(levels):
            if result is None:
                return None
            inner_start = result[0]
            if inner_start <= 0:
                return None
            # The byte just before the inner object belongs to its parent.
            result = self._find_inner(inner_start - 1)
        return result

    # ----------------------------------------------------------------- private

    def _find_inner(self, pos: int) -> Optional[Result]:
        if pos < 0 or pos >= len(self._data):
            return None
        guess = self._guess_start(pos)
        result = self._try(guess, pos)
        if result is not None:
            return result

        # The state machine guessed wrong (damaged data, odd framing).
        # Try earlier opening braces, nearest first.
        lo = max(0, pos - self._max_back)
        candidates = [lo + m.start() for m in _BRACE_RE.finditer(self._data[lo:pos])]
        tried = 0
        for start in reversed(candidates):
            if start == guess:
                continue
            result = self._try(start, pos)
            if result is not None:
                return result
            tried += 1
            if tried >= self._max_candidates:
                break
        return None

    def _guess_start(self, pos: int) -> Optional[int]:
        """Walk backwards to the ``{`` that opens the object holding ``pos``.

        ``pos`` must be the offset of a double quote that starts a JSON key,
        which is true for every anchor Glasshouse uses.
        """
        data = self._data
        depth = 0
        in_string = False
        i = pos
        limit = max(0, pos - self._max_back)
        while i >= limit:
            c = data[i]
            if c == _QUOTE:
                # A quote is escaped only if preceded by an odd number of
                # backslashes.
                backslashes = 0
                j = i - 1
                while j >= 0 and data[j] == _BACKSLASH:
                    backslashes += 1
                    j -= 1
                if backslashes % 2 == 0:
                    in_string = not in_string
            elif not in_string:
                if c == _CLOSE:
                    depth += 1
                elif c == _OPEN:
                    if depth == 0:
                        return i
                    depth -= 1
            i -= 1
        return None

    def _depth_exceeds_limit(self, text: str) -> bool:
        """Reject pathological nesting before invoking the JSON decoder."""
        depth = 0
        in_string = False
        escaped = False
        for char in text:
            if in_string:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    in_string = False
                continue
            if char == '"':
                in_string = True
            elif char in "{[":
                depth += 1
                if depth > self._max_depth:
                    return True
            elif char in "}]":
                depth = max(0, depth - 1)
        return False

    def _try(self, start: Optional[int], pos: int) -> Optional[Result]:
        if start is None or start < 0:
            return None
        if start in self._bad:
            return None

        cached = self._cache.get(start)
        if cached is None:
            raw = self._data[start : start + self._max_len]
            if not raw or raw[0] != _OPEN:
                self._bad.add(start)
                return None
            try:
                text = raw.decode("utf-8", "replace")
                if self._depth_exceeds_limit(text):
                    self._bad.add(start)
                    return None
                obj, end_chars = _DECODER.raw_decode(text)
            except (ValueError, RecursionError):
                # Truncated object, or not JSON at all.
                self._bad.add(start)
                return None
            cached = (end_chars, obj)
            self._cache[start] = cached

        end_chars, obj = cached
        # Containment is tested in character space because decoding may turn
        # invalid bytes into one replacement character each.
        prefix = self._data[start:pos]
        char_pos = len(prefix) if prefix.isascii() else len(prefix.decode("utf-8", "replace"))
        if char_pos < end_chars:
            # end is an estimate (characters <= bytes); callers only use start.
            return (start, start + end_chars, obj)
        return None
