"""Redact secrets from recovered strings and paths."""
from __future__ import annotations

import re
from typing import Dict, List, Tuple
from urllib.parse import unquote, urlsplit, urlunsplit

_PATTERNS: List[Tuple[str, "re.Pattern[str]"]] = [
    ("anthropic_key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{10,}")),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}")),
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    ("bearer", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{16,}")),
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]{0,400}?-----END [A-Z ]*PRIVATE KEY-----")),
    ("url_credentials", re.compile(r"\b([a-zA-Z][a-zA-Z0-9+.\-]*://)[^/\s:@]+:[^/\s:@]+@")),
    ("card_number", re.compile(r"\b(?:\d[ \-]?){13,19}\b")),
]

_SENSITIVE_QUERY_KEY = re.compile(
    r"(?i)^(token|access[_-]?token|id[_-]?token|refresh[_-]?token|api[_-]?key|apikey|key|"
    r"secret|client[_-]?secret|password|passwd|pwd|pw|pass|session|sid|auth|authorization|"
    r"code|signature|sig|otp|code_verifier|assertion)$"
)
SENSITIVE_FIELD = re.compile(
    r"(?i)(pass|pwd|pw|secret|token|otp|cvv|cvc|card|ssn|\bpin\b|api[_-]?key|auth|credential)"
)
_SENSITIVE_HEADERS = frozenset({
    "cookie", "set-cookie", "authorization", "proxy-authorization", "x-api-key",
    "x-auth-token", "x-csrf-token", "x-xsrf-token",
})
_QUERY_PAIR = re.compile(r"([^&=]+)=([^&]*)")
_INLINE_SECRET_PAIR = re.compile(
    r'''(?i)([?&#\s])((?:access[_-]?token|id[_-]?token|refresh[_-]?token|api[_-]?key|password|passwd|pwd|pw|secret|session|auth|authorization))=([^&#\s"'<>]+)'''
)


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


def redact_text(text: str, enabled: bool = True) -> str:
    """Mask known token formats and sensitive key/value pairs inside text."""
    if not enabled or not text:
        return text
    out = text
    for label, pattern in _PATTERNS:
        if label == "card_number":
            out = pattern.sub(lambda m: "[REDACTED:card_number]" if _luhn(m.group(0)) else m.group(0), out)
        elif label == "url_credentials":
            out = pattern.sub(lambda m: m.group(1) + "[REDACTED:url_credentials]@", out)
        else:
            out = pattern.sub(f"[REDACTED:{label}]", out)
    return _INLINE_SECRET_PAIR.sub(lambda m: m.group(1) + m.group(2) + "=[REDACTED]", out)


def _sensitive_key(key: str) -> bool:
    return bool(_SENSITIVE_QUERY_KEY.match(unquote(str(key))))


def _redact_query(query: str, enabled: bool) -> str:
    def replace(match: "re.Match[str]") -> str:
        key, value = match.group(1), match.group(2)
        return f"{key}=[REDACTED]" if _sensitive_key(key) else f"{key}={redact_text(value, enabled)}"
    return _QUERY_PAIR.sub(replace, query)


def redact_url(url: str, enabled: bool = True) -> str:
    """Redact URL credentials, sensitive query values, and token fragments."""
    if not enabled or not url:
        return url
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
    return urlunsplit((parts.scheme, netloc, parts.path, query, fragment))


def redact_path(value: object, enabled: bool = True) -> str:
    """Hide directory names while retaining a redacted filename hint."""
    if not enabled:
        return str(value)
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
    """Mask a whole value for likely credential fields, else known secrets."""
    if not enabled or not text:
        return text
    if looks_sensitive_field(field_hint):
        return f"[REDACTED:typed-into-sensitive-field len={len(text)}]"
    return redact_text(text, enabled)


def redact_headers(headers: Dict[str, object], enabled: bool = True) -> str:
    """Summarize HTTP headers, hiding credential-bearing values."""
    parts = []
    for key, value in headers.items():
        key = str(key)
        shown = "[REDACTED]" if enabled and key.strip().lower() in _SENSITIVE_HEADERS else redact_text(str(value), enabled)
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
