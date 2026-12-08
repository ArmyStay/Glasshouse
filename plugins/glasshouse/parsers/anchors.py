"""Escape-tolerant byte patterns for protocol anchors in raw memory.

The plain anchors (``"method":"Page.navigate"`` style) are fast literal
scans, but two evasions hide messages from them:

* JSON unicode escapes inside keys and values (``"\\u006dethod"``), and
* a message smuggled inside another JSON string (the payload of
  ``Target.sendMessageToTarget`` is an escaped JSON string), where every
  quote appears as ``\\"``.

The evaded patterns are regex-heavy, so :func:`evaded_matches` runs them
only inside small windows around escape markers (``\\uXXXX`` and escaped
structural characters) that already prove an escaped form is present.
"""
from __future__ import annotations

import re
from typing import Iterator, Match, Pattern

#: Escapes that can only occur inside an encoded/escaped JSON form.
_ESCAPE_MARKER = re.compile(rb"\\u[0-9a-fA-F]{4}|\\[\x22{}\[\],:]")


def hex4(code: int) -> str:
    """Four hex digits with case-insensitive classes (``\\u006d`` == ``\\u006D``)."""
    return "".join(f"[{digit}{digit.upper()}]" if digit.isalpha() else digit for digit in f"{code:04x}")


def json_quote() -> str:
    """One JSON string delimiter, possibly escaped by an enclosing string."""
    return r'(?:\x22|\\\x22|\\u0022)'


def json_char(char: str) -> str:
    """One fixed character of a JSON string: literal or ``\\uXXXX``-escaped."""
    return r"(?:%s|\\u%s)" % (re.escape(char), hex4(ord(char)))


def escaped_class(char_class: str) -> str:
    """One character of ``char_class``, or any ``\\uXXXX`` escape.

    The escape may encode a character outside the class; the JSON decoder
    validates the recovered object, so anchors may stay loose.
    """
    return r"(?:%s|\\u[0-9a-fA-F]{4})" % char_class


def json_string(text: str) -> str:
    """Regex matching the JSON string literal for ``text`` in escaped form."""
    return json_quote() + "".join(json_char(char) for char in text) + json_quote()


def evaded_matches(pattern: Pattern[bytes], data: bytes, window: int = 768) -> Iterator[Match[bytes]]:
    """Yield matches of ``pattern`` found near escape markers in ``data``.

    Matches overlapping two windows are yielded once.  The plain-text
    matches of the same pattern are included; callers de-duplicate.
    """
    seen = set()
    for marker in _ESCAPE_MARKER.finditer(data):
        lo = max(0, marker.start() - window)
        hi = min(len(data), marker.end() + window)
        for match in pattern.finditer(data, lo, hi):
            key = (match.start(), match.end())
            if key in seen:
                continue
            seen.add(key)
            yield match
