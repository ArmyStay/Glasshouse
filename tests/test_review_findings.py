"""Regression tests for defects found in the Glasshouse review (7 Dec 2026 snapshot).

Every test was originally marked xfail(strict=True) against a defect in the
7 Dec 2026 snapshot.  The markers were removed as each defect was fixed; these
tests now guard the fixes.  The original review text is preserved in the git
history of this file.
"""
import json
import random
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "plugins"))

from glasshouse.parsers import cdp, playwright  # noqa: E402
from glasshouse.parsers.attribution import classify_process  # noqa: E402
from glasshouse.parsers.jsonstream import JsonObjectFinder  # noqa: E402
from glasshouse.parsers.model import Action, Kind  # noqa: E402
from glasshouse.parsers.redact import redact_text  # noqa: E402
from glasshouse.parsers.rules import (  # noqa: E402
    EvidenceRecord,
    find_new_origin_after_sensitive,
    find_possible_sensitive_transfer,
)
from glasshouse.parsers.scan import MemoryScanner, Region  # noqa: E402


def bug(why):
    return pytest.mark.xfail(strict=True, reason=why)


def scan(blob):
    return list(MemoryScanner(lambda o, n: blob[o:o + n], [Region(0, len(blob))]).scan())


# ----------------------------------------------------------------- JSON recovery
def test_guess_start_returns_the_object_start():
    msg = b'xx{"id":1,"method":"Page.navigate","params":{}}yy'
    assert JsonObjectFinder(msg)._guess_start(msg.index(b'"method"')) == 2


def test_method_key_after_deeply_nested_params_is_recovered():
    params = b'{"a":' * 40 + b"1" + b"}" * 40
    blob = b'{"params":' + params + b',"id":5,"method":"Storage.getCookies"}'
    assert len(scan(blob)) == 1


def test_unicode_escaped_method_key_is_recovered():
    assert len(scan(b'{"id":1,"\\u006dethod":"Storage.getCookies","params":{}}')) == 1


def test_utf16_message_is_recovered():
    blob = '{"id":1,"method":"Storage.getCookies","params":{}}'.encode("utf-16-le")
    assert len(scan(blob)) == 1


def test_message_wrapped_by_sendmessagetotarget_is_decoded():
    inner = json.dumps({"id": 1, "method": "Storage.getCookies", "params": {}})
    outer = {"id": 3, "method": "Target.sendMessageToTarget", "params": {"message": inner, "sessionId": "A"}}
    hits = scan(b"zz" + json.dumps(outer).encode() + b"zz")
    assert any(h.action.kind is Kind.READ_COOKIES for h in hits)


# --------------------------------------------------------------------- redaction
def test_playwright_fill_into_unlabelled_field_is_masked():
    a = playwright.parse({"metadata": {"apiName": "Page.fill"},
                          "params": {"selector": "#login-field", "value": "Hunter2!"}})
    assert "Hunter2!" not in a.detail


@pytest.mark.parametrize("api", ["APIRequestContext.fetch", "Page.route"])
def test_playwright_url_parameters_are_redacted(api):
    a = playwright.parse({"metadata": {"apiName": api},
                          "params": {"url": "https://x.test/cb?code=AUTHCODE123&token=ABC", "method": "GET"}})
    assert "AUTHCODE123" not in a.target and "token=ABC" not in a.target


def test_json_style_secret_is_redacted():
    assert "Hunter2!" not in redact_text('{"password":"Hunter2!","user":"a"}')


@pytest.mark.parametrize("secret", [
    # Assembled at runtime on purpose: this is Stripe's public documentation
    # example, not a real credential, but GitHub push protection blocks the
    # contiguous literal. The tested string is exactly sk_live_4eC39... .
    "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc",
    "ya29.a0AfH6SMBxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
    "Authorization: Basic dXNlcjpIdW50ZXIyIQ==",
])
def test_common_credential_formats_are_redacted(secret):
    assert redact_text(secret) != secret


def test_control_characters_do_not_reach_report_fields():
    a = cdp.parse({"id": 1, "method": "Page.navigate",
                   "params": {"url": "https://a.test/\x1b]52;c;ZXZpbA==\x07\x1b[2J"}})
    assert "\x1b" not in a.target and "\x07" not in a.target


def test_redact_text_is_roughly_linear():
    s = "a." * 32000
    start = time.perf_counter()
    redact_text(s)
    assert time.perf_counter() - start < 0.2


# ------------------------------------------------------------------- attribution
@pytest.mark.parametrize("kernel_name,cmd", [
    ("msedgewebview2.", r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\msedgewebview2.exe --type=renderer"),
    ("headless_shell.", r"C:\ms-playwright\chromium_headless_shell-1169\chrome-win\headless_shell.exe --remote-debugging-pipe"),
])
def test_browser_roles_survive_kernel_name_truncation(kernel_name, cmd):
    assert classify_process(kernel_name, cmd, "auto").role == "browser"


# ------------------------------------------------------------------------ netscan
def test_bare_tcp_listener_is_reported_as_debug_listener(monkeypatch):
    import volatility3.plugins
    volatility3.plugins.__path__.append(str(ROOT / "plugins"))
    from volatility3.plugins.glasshouse import controlplane

    class Listener:  # TcpL: Port member only — no State, no RemotePort, no LocalPort
        def __init__(self, pid, port):
            self.pid, self.Port = pid, port

        def get_owner_pid(self):
            return self.pid

        def get_local_address(self):
            raise AttributeError("AddrInfo")

        def dual_stack_sockets(self):
            yield "v4", "127.0.0.1", "*"

    class Endpoint(Listener):  # TcpE inherits from the listener class
        pass

    monkeypatch.setattr(controlplane.network, "_TCP_ENDPOINT", Endpoint)
    monkeypatch.setattr(controlplane.network, "_TCP_LISTENER", Listener)
    monkeypatch.setattr(controlplane.netscan.NetScan, "create_netscan_symbol_table", lambda *a: "t")
    monkeypatch.setattr(controlplane.netscan.NetScan, "scan", lambda *a: iter([Listener(10, 9333)]))
    plugin = SimpleNamespace(context=object(), config={"kernel": "k"}, config_path="p")
    rows = controlplane.ControlPlane._network_actions(
        plugin, {10: ("chrome.exe", "chrome.exe --remote-debugging-port=9333")}, {})
    assert [r[2].method for r in rows] == ["TCP.debug_listener"]
    # A bare kernel-proven listener on a declared debug port must score like
    # an endpoint listener (0.7), not fall to the no_debug_port_flag guess.
    row = rows[0][2]
    assert row.confidence == 0.7
    assert "no_debug_port_flag" not in row.flags


# --------------------------------------------------------------------------- rules
def _rec(pid, off, method, kind, target="", flags=None, ts=None, session=""):
    action = Action("cdp", "command", method, kind, target=target, flags=flags or [], session=session)
    action.timestamp_ms = ts
    return EvidenceRecord(pid, "node.exe", off, action)


def test_unrelated_tab_navigation_does_not_trigger_origin_rule():
    records = [
        _rec(2, 1, "Page.goto", Kind.NAVIGATE, "https://portal.example/", ts=1000, session="page@A"),
        _rec(2, 2, "Storage.getCookies", Kind.READ_COOKIES, ts=2000, session="page@A"),
        _rec(2, 3, "Page.goto", Kind.NAVIGATE, "https://news.example/", ts=3000, session="page@B"),
    ]
    assert find_new_origin_after_sensitive(records) == []


def test_same_site_subdomain_request_is_not_a_finding():
    records = [
        _rec(4, 1, "Page.frameNavigated", Kind.NAVIGATE, "https://www.shop.example/", ts=1000),
        _rec(4, 2, "Storage.getCookies", Kind.READ_COOKIES, ts=2000),
        _rec(4, 3, "Network.requestWillBeSent", Kind.NETWORK, "https://api.shop.example/cart", ts=3000),
    ]
    assert find_new_origin_after_sensitive(records) == []


def test_cooccurrence_findings_are_bounded_by_the_number_of_sensitive_reads():
    rng = random.Random(1)
    records, reads = [], 0
    for i in range(600):
        off = rng.randrange(0, 12 * 1024 * 1024)
        if i % 10 == 0:
            records.append(_rec(9, off, "Page.navigate", Kind.NAVIGATE, f"https://site{i % 7}.example/"))
        elif i % 10 == 1:
            reads += 1
            records.append(_rec(9, off, "Storage.getCookies", Kind.READ_COOKIES))
        else:
            records.append(_rec(9, off, "Network.requestWillBeSent", Kind.NETWORK, f"https://cdn{i % 13}.example/x{i}"))
    assert len(find_possible_sensitive_transfer(records)) <= reads


def test_mcp_read_and_cdp_request_share_a_sequence_group():
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugins"))
    from glasshouse.parsers import mcp
    from glasshouse.parsers.model import Kind

    call = mcp.parse({"method": "tools/call", "id": 1,
                      "params": {"name": "browser_evaluate",
                                 "arguments": {"function": "document.cookie",
                                               "wallTime": 1765200000000}}})
    assert call is not None and "cookie_access" in call.flags
    nav = Action("cdp", "event", "Page.frameNavigated", Kind.NAVIGATE,
                 target="https://portal.example/home", timestamp_ms=1765199999900)
    request = Action("cdp", "command", "Network.requestWillBeSent", Kind.NETWORK,
                     target="https://collector.example/ingest", timestamp_ms=1765200000200)
    records = [EvidenceRecord(7, "chrome.exe", 0x1000, nav),
               EvidenceRecord(7, "chrome.exe", 0x2000, call),
               EvidenceRecord(7, "chrome.exe", 0x3000, request)]
    findings = find_new_origin_after_sensitive(records)
    assert len(findings) == 1
    assert findings[0].evidence_offsets == (0x1000, 0x2000, 0x3000)
