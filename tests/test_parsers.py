import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugins"))
from glasshouse.parsers import cdp, playwright
from glasshouse.parsers.scan import MemoryScanner, Region
from glasshouse.parsers.model import Kind, Risk
from glasshouse.parsers.redact import redact_url
from http.server import ThreadingHTTPServer
from threading import Thread
from urllib.request import urlopen
from urllib.error import HTTPError
from demo.canary_server import Handler


def test_cdp_validates_and_redacts():
    action = cdp.parse({"id": 4, "method": "Input.insertText", "params": {"text": "Hunter2!"}})
    assert action and action.kind is Kind.TYPE and action.detail != "Hunter2!"
    assert cdp.parse({"method": "Accessibility.getFullAXTree"}) is None
    assert cdp.parse({"id": 4, "method": "Fake.run", "params": {}}) is None
    assert cdp.parse({"id": 4, "method": "Page.navigate", "params": {}, "result": {}}) is None


def test_cdp_key_event_redaction_and_navigation_event_url():
    key = cdp.parse({"id": 3, "method": "Input.dispatchKeyEvent", "params": {"type": "keyDown", "text": "s"}})
    assert key and key.kind is Kind.TYPE and key.detail == "[REDACTED:typed-input len=1]"
    nav = cdp.parse({"method": "Page.frameNavigated", "params": {"frame": {"url": "https://example.test/login?token=abc", "name": "login"}}})
    assert nav and nav.target == "https://example.test/login?token=[REDACTED]"
    assert nav.detail == "login"


def test_sensitive_eval_flags():
    action = cdp.parse({"id": 2, "method": "Runtime.evaluate", "params": {"expression": "document.cookie"}})
    assert action and action.risk is Risk.HIGH and "cookie_access" in action.flags


def test_playwright_metadata_and_password_field_redaction():
    item = {"id": 12, "guid": "g1", "metadata": {"apiName": "Locator.fill", "wallTime": 1700000000000, "location": {"file": "agent.js", "line": 8}}, "params": {"selector": "input[name=password]", "value": "secret"}}
    action = playwright.parse(item)
    assert action and action.kind is Kind.TYPE and action.timestamp_ms == 1700000000000
    assert action.source == "agent.js:8" and action.detail != "secret"
    assert playwright.parse({**item, "metadata": {**item["metadata"], "internal": True}}) is None


def test_url_redaction_handles_sensitive_query_fields():
    assert redact_url("https://example.test/?user=alice&pw=hunter2&view=home") == "https://example.test/?user=alice&pw=[REDACTED]&view=home"


def test_scanner_cdp_playwright_and_static_decoy():
    blob = b'junk {"id":1,"method":"Page.navigate","params":{"url":"https://example.test"}}\x00' + b'{"id":2,"guid":"g","metadata":{"apiName":"Page.goto","wallTime":1700000000000},"params":{"url":"https://example.test"}}' + b' Page.navigate\x00Input.insertText\x00Runtime.callFunctionOn\x00'
    hits = list(MemoryScanner(lambda off, size: blob[off:off+size], [Region(0, len(blob))], chunk_size=4096, overlap=64).scan())
    assert len(hits) == 2
    assert {h.action.framework for h in hits} == {"cdp", "playwright"}


def test_scanner_finds_record_crossing_chunk_boundary_once():
    first = b"A" * 60 + b'{"id":7,"method":"Page.navigate","params":{"url":"https://crossing.test"}}'
    second = b"B" * 70 + b'{"id":8,"method":"Page.reload","params":{}}'
    blob = first + b"X" * 15 + second
    hits = list(MemoryScanner(lambda off, size: blob[off:off+size], [Region(0, len(blob))], chunk_size=128, overlap=96).scan())
    assert len(hits) == 2
    assert {hit.action.message_id for hit in hits} == {7, 8}


def test_private_regions_only_by_default_and_shared_opt_in():
    blob = b'{"id":1,"method":"Page.navigate","params":{}}'
    region = Region(0, len(blob), private=False)
    assert list(MemoryScanner(lambda o, n: blob[o:o+n], [region]).scan()) == []
    assert len(list(MemoryScanner(lambda o, n: blob[o:o+n], [region], include_shared=True).scan())) == 1


def test_local_canary_serves_page_without_external_resources():
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with urlopen(f"http://127.0.0.1:{server.server_port}/", timeout=2) as response:
            page = response.read().decode("utf-8")
            assert response.status == 200
            assert "Glasshouse Local Canary" in page
            assert "glasshouse-demo-42" not in page  # value is entered by the driver, not preloaded
            assert "https://" not in page  # no third-party resource/script requests
        try:
            urlopen(f"http://127.0.0.1:{server.server_port}/not-found", timeout=2)
        except HTTPError as error:
            assert error.code == 404
        else:
            raise AssertionError("unknown path should return 404")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_scanner_rejects_malformed_json_and_honors_region_cap():
    malformed = b'{"id":1,"method":"Page.navigate","params":{"url":"unterminated}'
    assert list(MemoryScanner(lambda o, n: malformed[o:o+n], [Region(0, len(malformed))]).scan()) == []
    valid = b'{"id":1,"method":"Page.navigate","params":{}}'
    assert list(MemoryScanner(lambda o, n: valid[o:o+n], [Region(0, len(valid))], max_region=1).scan()) == []
