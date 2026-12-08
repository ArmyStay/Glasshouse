import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugins"))
from glasshouse.parsers import cdp, playwright
from glasshouse.parsers.scan import MemoryScanner, Region
from glasshouse.parsers.model import Kind, Risk


def test_cdp_validates_and_redacts():
    action = cdp.parse({"id": 4, "method": "Input.insertText", "params": {"text": "Hunter2!"}})
    assert action and action.kind is Kind.TYPE and action.detail != "Hunter2!"
    assert cdp.parse({"method": "Accessibility.getFullAXTree"}) is None
    assert cdp.parse({"id": 4, "method": "Fake.run", "params": {}}) is None
    assert cdp.parse({"id": 4, "method": "Page.navigate", "params": {}, "result": {}}) is None


def test_sensitive_eval_flags():
    action = cdp.parse({"id": 2, "method": "Runtime.evaluate", "params": {"expression": "document.cookie"}})
    assert action and action.risk is Risk.HIGH and "cookie_access" in action.flags


def test_playwright_metadata():
    item = {"id": 12, "guid": "g1", "metadata": {"apiName": "Locator.fill", "wallTime": 1700000000000, "location": {"file": "agent.js", "line": 8}}, "params": {"selector": "input[name=password]", "value": "secret"}}
    action = playwright.parse(item)
    assert action and action.kind is Kind.TYPE and action.timestamp_ms == 1700000000000
    assert action.source == "agent.js:8" and action.detail != "secret"
    assert playwright.parse({**item, "metadata": {**item["metadata"], "internal": True}}) is None


def test_scanner_cdp_playwright_and_static_decoy():
    blob = b'junk {"id":1,"method":"Page.navigate","params":{"url":"https://example.test"}}\x00' + b'{"id":2,"guid":"g","metadata":{"apiName":"Page.goto","wallTime":1700000000000},"params":{"url":"https://example.test"}}' + b' Page.navigate\x00Input.insertText\x00Runtime.callFunctionOn\x00'
    hits = list(MemoryScanner(lambda off, size: blob[off:off+size], [Region(0, len(blob))], chunk_size=4096, overlap=64).scan())
    assert len(hits) == 2
    assert {h.action.framework for h in hits} == {"cdp", "playwright"}


def test_private_regions_only_by_default():
    blob = b'{"id":1,"method":"Page.navigate","params":{}}'
    assert list(MemoryScanner(lambda o, n: blob[o:o+n], [Region(0, len(blob), private=False)]).scan()) == []
