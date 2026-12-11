"""Redact secrets from recovered strings and paths."""
from __future__ import annotations

import re
import unicodedata
from typing import Dict, List, Tuple
from urllib.parse import unquote, urlsplit, urlunsplit

#: Patterns are matched against untrusted recovered memory.  Quantifiers that
#: can span arbitrary runs are bounded so a hostile buffer cannot make
#: redaction quadratic.
_PATTERNS: List[Tuple[str, "re.Pattern[str]"]] = [
    ("anthropic_key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{10,}")),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}")),
    ("stripe_key", re.compile(r"\b[rs]k_(?:live|test)_[A-Za-z0-9]{16,}")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}")),
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("google_oauth", re.compile(r"\bya29\.[A-Za-z0-9_\-]{10,}")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,1024}\.[A-Za-z0-9_\-]{8,1024}\.[A-Za-z0-9_\-]{8,1024}")),
    ("bearer", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{16,}")),
    ("basic_auth", re.compile(r"(?i)\bbasic\s+[A-Za-z0-9+/]{16,}={0,2}")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]{0,400}?-----END [A-Z ]*PRIVATE KEY-----")),
    ("url_credentials", re.compile(r"\b([a-zA-Z][a-zA-Z0-9+.\-]{0,63}://)[^/\s:@]{1,256}:[^/\s:@]{1,256}@")),
    ("card_number", re.compile(r"\b(?:\d[ \-]?){13,19}\b")),
]

#: Every sensitive key form in one alternation: the single source of truth for
#: the query-key matcher and both key=value pair matchers.  The three lists
#: used to drift apart (F3: ``aws_secret_access_key`` and ``sessionid`` leaked
#: because only some of them knew the names); one constant cannot drift.
_SECRET_KEY = (
    r"(?:"
    r"password|passwd|pwd|pw|pass|"
    r"token|tok|"
    r"(?:access|id|refresh|auth|session)[_-]?token|"
    r"api[_-]?key|apikey|key|"
    r"secret(?:[_-]?(?:key|access[_-]?key|token))?|"
    r"aws[_-]?secret[_-]?access[_-]?key|"
    r"client[_-]?secret|private[_-]?key|"
    r"session(?:[_-]?(?:key|id|token))?|jsessionid|phpsessid|sid|"
    r"auth(?:orization)?|"
    r"credential|"
    r"code[_-]?verifier|code|signature|sig|otp|assertion"
    r")"
)

#: Query-parameter names are matched whole and case-insensitively (F1):
#: ``?Token=`` is as sensitive as ``?token=``.
_SENSITIVE_QUERY_KEY = re.compile(r"^(?:" + _SECRET_KEY + r")$", re.IGNORECASE)

SENSITIVE_FIELD = re.compile(
    r"(?i)(pass|pwd|pw|secret|token|otp|cvv|cvc|card|ssn|\bpin\b|api[_-]?key|auth|credential)"
)
_SENSITIVE_HEADERS = frozenset({
    "cookie", "set-cookie", "authorization", "proxy-authorization", "x-api-key",
    "x-auth-token", "x-csrf-token", "x-xsrf-token",
})
#: Header names carry secrets outside that fixed set (X-Secret, Api-Key,
#: X-Amz-Security-Token, ... — F2); any name shaped like a credential is
#: masked.
_SENSITIVE_HEADER_NAME = re.compile(
    r"(?:^|[-_])(?:api[_-]?key|apikey|secret|token|auth|credential|security[_-]?token|session|cookie)"
)
#: Pass 1 for key=value pairs: the key alternation lives IN the regex, so
#: every match is sensitive by construction and its value is masked whole.
#: That invariant is what makes wide value classes safe: a non-sensitive key
#: is never matched, so its value cannot swallow (and thereby hide) a
#: password=... sitting inside it.  Quoted keys tolerate inner whitespace
#: ("password "), quoted values are escape-aware ("abc\"def"), and bare
#: values run over internal spaces to structural terminators (F6: mask
#: "password=a b c" entirely rather than leaking "b c" — deliberate
#: over-redaction for shareable output; a following , ; & } or quote still
#: terminates so neighbouring fields survive).
_JSON_SECRET_PAIR = re.compile(
    r"""(?i)(["']?)\s*(""" + _SECRET_KEY + r""")\s*\1\s*[:=]\s*"""
    r"""(?:"((?:\\.|[^"\\]){1,512})"|'((?:\\.|[^'\\]){1,512})'|([^,;}&"'<>\r\n]{1,512}))"""
)

#: Pass 2 catches exotic key spellings the alternation cannot express
#: (fullwidth \uff50\uff41\uff53\uff53\uff57\uff4f\uff52\uff44 and friends): the key is
#: captured loosely and NFKC-folded before the same sensitive-name search.
#: Non-matches come back unchanged; pass 1 has already scrubbed anything
#: ASCII inside them.  The bare-value class here stays tight (no spaces) so
#: an unchanged match spans as little as possible.
_FOLDED_SECRET_PAIR = re.compile(
    r"""(?i)(["'])([^"']{1,64}?)\1\s*[:=]\s*"""
    r"""(?:"((?:\\.|[^"\\]){1,512})"|'((?:\\.|[^'\\]){1,512})'|([^\s"',;}&<>]{1,512}))"""
)
_SECRET_KEY_RE = re.compile(_SECRET_KEY, re.IGNORECASE)

#: Inline pairs keep their anchored context character: values may contain
#: spaces now (F6) but stop at & and # so "?token=a&user=b" cannot swallow
#: the next pair.
_INLINE_SECRET_PAIR = re.compile(
    r"(?i)([?&#\s])(" + _SECRET_KEY + r")=([^&#,;{}\"'<>\r\n]{1,512})"
)

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]")
_CONTROL_ESCAPES = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}


def sanitize_text(text: str) -> str:
    """Neutralise control characters recovered from untrusted memory.

    ESC/OSC sequences from hostile content must never reach a terminal grid.
    Tabs and line breaks survive as escaped text; other controls become
    ``\\xNN`` so evidence stays visible but inert.  Idempotent.
    """
    if not text or not _CONTROL_RE.search(text):
        return text
    return _CONTROL_RE.sub(lambda m: _CONTROL_ESCAPES.get(m.group(0), ("\\x%02x" if ord(m.group(0)) <= 255 else "\\u%04x") % ord(m.group(0))), text)


def _luhn(digits: str) -> bool:
    numbers = [int(c) for c in digits if c.isdigit()]
    if not 13 <= len(numbers) <= 19:
        return False
    total = 0
    for index, digit in enumerate(reversed(numbers)):
        if index % 2:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def _pair_sub(match: "re.Match[str]", check_key: bool = False) -> str:
    """Mask the value of a matched pair; quotes and surroundings survive."""
    if check_key and not _is_secret_key(match.group(2)):
        return match.group(0)
    value_group = next((group for group in (3, 4, 5) if match.group(group) is not None), None)
    if value_group is None:
        return match.group(0)
    start = match.start(value_group) - match.start(0)
    end = match.end(value_group) - match.start(0)
    return match.group(0)[:start] + "[REDACTED]" + match.group(0)[end:]


def _is_secret_key(name: str) -> bool:
    """Sensitive-name search on the NFKC-folded key (kills fullwidth forms)."""
    return bool(_SECRET_KEY_RE.search(unicodedata.normalize("NFKC", str(name))))


def redact_text(text: str, enabled: bool = True) -> str:
    """Mask known token formats and sensitive key/value pairs inside text."""
    if not text:
        return text
    if not enabled:
        return sanitize_text(text)
    out = text
    for label, pattern in _PATTERNS:
        if label == "card_number":
            out = pattern.sub(lambda m: "[REDACTED:card_number]" if _luhn(m.group(0)) else m.group(0), out)
        elif label == "url_credentials":
            out = pattern.sub(lambda m: m.group(1) + "[REDACTED:url_credentials]@", out)
        else:
            out = pattern.sub(f"[REDACTED:{label}]", out)
    out = _JSON_SECRET_PAIR.sub(_pair_sub, out)
    out = _FOLDED_SECRET_PAIR.sub(lambda m: _pair_sub(m, check_key=True), out)
    out = _INLINE_SECRET_PAIR.sub(lambda m: m.group(1) + m.group(2) + "=[REDACTED]", out)
    return sanitize_text(out)


def _sensitive_key(key: str) -> bool:
    return bool(_SENSITIVE_QUERY_KEY.match(unquote(str(key))))


def _redact_query(query: str, enabled: bool) -> str:
    """Linear per-pair query redaction.

    F4: the old ``_QUERY_PAIR`` regex backtracked per start position and
    burned ~20 s of CPU on a 400 KB separator-less query — a hostile page
    could stall a whole scan with one crafted URL.  Splitting on the
    separators is O(n) and preserves the ``key=[REDACTED]`` output format.
    """
    parts = []
    for segment in query.split("&"):
        if "=" not in segment:
            parts.append(segment)
            continue
        key, value = segment.split("=", 1)
        if _sensitive_key(key):
            parts.append(f"{key}=[REDACTED]")
        else:
            parts.append(f"{key}={redact_text(value, enabled)}")
    return "&".join(parts)


def redact_url(url: str, enabled: bool = True) -> str:
    """Redact URL credentials, sensitive query values, and token fragments."""
    if not url:
        return url
    if not enabled:
        return sanitize_text(url)
    try:
        parts = urlsplit(url)
    except ValueError:
        return redact_text(url, enabled)
    if not parts.scheme and not parts.netloc:
        return redact_text(url, enabled)
    netloc = parts.netloc
    if "@" in netloc:
        netloc = "[REDACTED:url_credentials]@" + netloc.rsplit("@", 1)[1]
    query = _redact_query(parts.query, enabled) if parts.query else ""
    fragment = parts.fragment
    if fragment:
        if "?" in fragment:
            prefix, fragment_query = fragment.rsplit("?", 1)
            fragment = prefix + "?" + _redact_query(fragment_query, enabled)
        elif "=" in fragment:
            fragment = _redact_query(fragment.lstrip("#/"), enabled)
        fragment = redact_text(fragment, enabled)
    return sanitize_text(urlunsplit((parts.scheme, netloc, parts.path, query, fragment)))


def redact_path(value: object, enabled: bool = True) -> str:
    """Hide directory names while retaining a redacted filename hint."""
    if not enabled:
        return sanitize_text(str(value))
    if isinstance(value, (list, tuple)):
        return ", ".join(redact_path(item, enabled) for item in value)
    text = str(value)
    if not text:
        return text
    basename = text.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    return "[PATH]/" + redact_text(basename, enabled)


def looks_sensitive_field(name: str) -> bool:
    return bool(name) and bool(SENSITIVE_FIELD.search(name))


def redact_typed(text: str, field_hint: str = "", enabled: bool = True) -> str:
    """Mask a whole typed value; the field hint only picks the label.

    Typed values are credential-shaped by default: a fill into an unlabelled
    field may still be a password, so the value is never kept verbatim.
    """
    if not enabled or not text:
        return sanitize_text(str(text))
    if looks_sensitive_field(field_hint):
        return f"[REDACTED:typed-into-sensitive-field len={len(text)}]"
    return f"[REDACTED:typed-input len={len(text)}]"


def _sensitive_header_name(name: str) -> bool:
    """A header is credential-bearing by name — fixed set or shape (F2)."""
    lowered = str(name).strip().lower()
    return lowered in _SENSITIVE_HEADERS or bool(_SENSITIVE_HEADER_NAME.search(lowered))


def redact_headers(headers: Dict[str, object], enabled: bool = True) -> str:
    """Summarize HTTP headers, hiding credential-bearing values."""
    parts = []
    for key, value in headers.items():
        key = str(key)
        shown = "[REDACTED]" if enabled and _sensitive_header_name(key) else redact_text(str(value), enabled)
        parts.append(f"{key}={shown}")
    return ", ".join(parts)


def cookie_names(cookies: object) -> str:
    """List cookie names only; never serialize their values."""
    names = []
    if isinstance(cookies, list):
        for item in cookies:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                names.append(item["name"])
            elif isinstance(item, str):
                names.append(item.split("=", 1)[0])
    return ", ".join(names)


def redact_script(value: object, enabled: bool = True) -> str:
    """Scripts can encode secrets in arbitrary syntax; never publish them by default."""
    text = str(value)
    return "[REDACTED:script]" if enabled and text else sanitize_text(text)

def redact_key(value: object, enabled: bool = True) -> str:
    """Keep navigation keys only; printable keys can reconstruct credentials."""
    text = str(value)
    safe = {"Enter", "Tab", "Escape", "Backspace", "Delete", "ArrowUp", "ArrowDown", "ArrowLeft", "ArrowRight", "Home", "End", "PageUp", "PageDown", "Shift", "Control", "Alt", "Meta"}
    return sanitize_text(text) if not enabled or text in safe or not text else "[REDACTED:key]"
