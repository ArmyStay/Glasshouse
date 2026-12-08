"""Redact secrets from recovered strings.

A memory image can hold API keys, session cookies and passwords typed into a
login form.  A forensic report that copies them out of the evidence becomes a
second place the secret leaks, so Glasshouse masks them by default.  Pass
``enabled=False`` (the plugin's ``--no-redact``) only when the raw value is
needed and the handling of the report allows it.
"""

from __future__ import annotations

import re
from typing import Dict, List, Tuple
from urllib.parse import unquote, urlsplit, urlunsplit

# (label, pattern).  Order matters: the Anthropic pattern must run before the
# generic OpenAI one, which would otherwise swallow it.
_PATTERNS: List[Tuple[str, "re.Pattern[str]"]] = [
    ("anthropic_key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{10,}")),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{20,}")),
    (
        "github_token",
        re.compile(
            r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}"
        ),
    ),
    ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")),
    ("bearer", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{16,}")),
    (
        "private_key",
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]{0,400}?-----END [A-Z ]*PRIVATE KEY-----"
        ),
    ),
    ("url_credentials", re.compile(r"\b([a-zA-Z][a-zA-Z0-9+.\-]*://)[^/\s:@]+:[^/\s:@]+@")),
    ("card_number", re.compile(r"\b(?:\d[ \-]?){13,19}\b")),
]

_SENSITIVE_QUERY_KEY = re.compile(
    r"(?i)^(token|access[_-]?token|id[_-]?token|refresh[_-]?token|api[_-]?key|apikey|key|"
    r"secret|client[_-]?secret|password|passwd|pwd|pw|pass|session|sid|auth|authorization|"
    r"code|signature|sig|otp|code_verifier|assertion)$"
)

#: Field names that suggest the value is a credential.
SENSITIVE_FIELD = re.compile(
    r"(?i)(pass|pwd|secret|token|otp|cvv|cvc|card|ssn|\bpin\b|api[_-]?key|auth|credential)"
)

_SENSITIVE_HEADERS = frozenset(
    {
        "cookie",
        "set-cookie",
        "authorization",
        "proxy-authorization",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
        "x-xsrf-token",
    }
)

_QUERY_PAIR = re.compile(r"([^&=]+)=([^&]*)")


def _luhn(digits: str) -> bool:
    """Luhn check, so long numbers that are not card numbers stay visible."""
    numbers = [int(c) for c in digits if c.isdigit()]
    if not 13 <= len(numbers) <= 19:
        return False
    total = 0
    for index, digit in enumerate(reversed(numbers)):
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def redact_text(text: str, enabled: bool = True) -> str:
    """Mask known secret shapes inside a string."""
    if not enabled or not text:
        return text
    out = text
    for label, pattern in _PATTERNS:
        if label == "card_number":
            out = pattern.sub(
                lambda m: "[REDACTED:card_number]" if _luhn(m.group(0)) else m.group(0), out
            )
        elif label == "url_credentials":
            out = pattern.sub(lambda m: m.group(1) + "[REDACTED:url_credentials]@", out)
        else:
            out = pattern.sub(f"[REDACTED:{label}]", out)
    return out


def _sensitive_key(key: str) -> bool:
    try:
        return bool(_SENSITIVE_QUERY_KEY.match(unquote(key)))
    except Exception:
        return False


def _redact_query(query: str, enabled: bool) -> str:
    def replace(match: "re.Match[str]") -> str:
        key, value = match.group(1), match.group(2)
        if _sensitive_key(key):
            return f"{key}=[REDACTED]"
        return f"{key}={redact_text(value, enabled)}"

    return _QUERY_PAIR.sub(replace, query)


def redact_url(url: str, enabled: bool = True) -> str:
    """Mask credentials and sensitive query values, keeping the URL readable."""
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
    rebuilt = urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))
    return redact_text(rebuilt, enabled)


def looks_sensitive_field(name: str) -> bool:
    """True when a selector or field name suggests a credential field."""
    return bool(name) and bool(SENSITIVE_FIELD.search(name))


def redact_typed(text: str, field_hint: str = "", enabled: bool = True) -> str:
    """Mask text typed into a field.

    If the field looks like a password or token box the whole value is
    replaced, because even its length can matter; otherwise only known
    secret shapes are masked.
    """
    if not enabled or not text:
        return text
    if looks_sensitive_field(field_hint):
        return f"[REDACTED:typed-into-sensitive-field len={len(text)}]"
    return redact_text(text, enabled)


def redact_headers(headers: Dict[str, object], enabled: bool = True) -> str:
    """Summarise HTTP headers, hiding credential-bearing values."""
    parts: List[str] = []
    for key, value in headers.items():
        key = str(key)
        shown = str(value)
        if enabled and key.strip().lower() in _SENSITIVE_HEADERS:
            shown = "[REDACTED]"
        else:
            shown = redact_text(shown, enabled)
        parts.append(f"{key}={shown}")
    return ", ".join(parts)


def cookie_names(cookies: object) -> str:
    """List cookie names only.  Names are evidence; values are secrets."""
    names: List[str] = []
    if isinstance(cookies, list):
        for item in cookies:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                names.append(item["name"])
            elif isinstance(item, str):
                names.append(item.split("=", 1)[0])
    return ", ".join(names)
