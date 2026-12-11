"""Redaction security regressions (penetration-test battery, Phases 0+1).

Every case here came from the internal pentest: adversarial forms that made raw
secrets survive redaction into shareable output.  All must mask; the
non-regression contracts at the bottom pin what must NOT be masked (redaction
that eats evidence is a defect too).
"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "plugins"))
import volatility3.plugins
volatility3.plugins.__path__.append(str(ROOT / "plugins"))

from glasshouse.parsers.redact import redact_headers, redact_text, redact_url  # noqa: E402
from glasshouse.parsers import mcp  # noqa: E402

S = "SECRETVALUE_battery_12345"


# --------------------------------------------------------------- F1 (Phase 0)
@pytest.mark.parametrize("url", [
    f"https://api.x/y?Token={S}",
    f"https://api.x/y?API_KEY={S}",
    f"https://api.x/y?Password={S}",
    f"https://api.x/y?SID={S}",
    f"https://api.x/y?tok%65n={S}",
])
def test_query_keys_are_case_insensitive(url):
    out = redact_url(url)
    assert S not in out
    assert "[REDACTED]" in out


# --------------------------------------------------------------- F2 (Phase 0)
@pytest.mark.parametrize("name", ["X-Secret", "Api-Key", "X-Amz-Security-Token"])
def test_credential_shaped_header_names_are_masked(name):
    out = redact_headers({name: S})
    assert S not in out


def test_ordinary_header_values_survive():
    out = redact_headers({"Accept": "application/json", "User-Agent": "Mozilla/5.0"})
    assert "application/json" in out and "Mozilla/5.0" in out


# ------------------------------------------------------- F3 / F8 (Phase 0)
@pytest.mark.parametrize("text", [
    '{"aws_secret_access_key": "' + S + '"}',
    "aws_secret_access_key=" + S,
    "sessionid=" + S + "; Path=/",
    "jsessionid=" + S,
    "fetch('https://e/?tok=" + S + "')",
])
def test_key_list_gap_secrets_are_masked(text):
    out = redact_text(text)
    assert S not in out
    assert "[REDACTED]" in out


# --------------------------------------------------------------- F7 (Phase 0)
def test_mcp_generic_arguments_are_pattern_scrubbed():
    action = mcp.parse({"method": "tools/call", "id": 9,
                        "params": {"name": "browser_custom",
                                   "arguments": {"note": "api_key=" + S}}})
    assert action is not None
    assert S not in action.detail


# ------------------------------------------------- non-regression contracts
def test_nonsensitive_query_values_survive():
    assert redact_url("https://example.test/?user=alice&pw=hunter2&view=home") == \
        "https://example.test/?user=alice&pw=[REDACTED]&view=home"


def test_fragment_state_survives():
    out = redact_url("https://example.test/cb#access_token=secret-value&state=ok")
    assert "state=ok" in out and "secret-value" not in out


def test_json_user_field_survives():
    out = redact_text('{"password":"Hunter2!","user":"a"}')
    assert "Hunter2!" not in out and '"user":"a"' in out


# --------------------------------------- F5/F6 (Phase 1): JSON-pair escapes
@pytest.mark.parametrize("text", [
    '{"password ": "' + S + '"}',
    '{"ｐａｓｓｗｏｒｄ": "' + S + '"}',
    '{"password": "abc\\"' + S + '"}',
])
def test_json_pair_escape_forms_are_masked(text):
    assert S not in redact_text(text)


def test_multiword_secret_value_is_masked_fully():
    assert S not in redact_text("password=alpha " + S + " omega")


def test_short_bearer_token_is_masked():
    secret = "shorttok"
    assert secret not in redact_text("Authorization: Bearer " + secret)


# ------------------------------------------------- swallow-trap regressions
def test_nonsensitive_key_does_not_hide_an_inner_secret():
    # A wide value class on a NON-sensitive key would swallow the pair behind
    # it — the sensitive-key decision must stay in-regex so this cannot happen.
    out = redact_text("note=hello password=" + S)
    assert "note=hello" in out
    assert S not in out


def test_secret_inside_a_quoted_value_is_still_masked():
    out = redact_text('{"note": "x password=' + S + '"}')
    assert S not in out


# ----------------------------------------------------- F4 (Phase 1): ReDoS
def test_query_redaction_is_linear():
    import time
    start = time.perf_counter()
    out = redact_url("https://api.x/y?" + "a" * 400_000)
    assert time.perf_counter() - start < 0.1
    assert "aaa" in out
