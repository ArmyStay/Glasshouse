import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "plugins"))

from glasshouse.parsers import mcp
from glasshouse.parsers.model import Action, Kind, Risk
from glasshouse.parsers.rules import EvidenceRecord
from glasshouse.parsers.scan import MemoryScanner, Region


def test_mcp_browser_tool_call_is_agent_intent():
    call = mcp.parse({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                      "params": {"name": "browser_click",
                                 "arguments": {"element": "Login button", "ref": "s1e3"}}})
    assert call and call.framework == "mcp"
    assert call.kind is Kind.CLICK and "agent_intent" in call.flags
    assert "Login button" in call.target and "s1e3" in call.target


def test_mcp_chrome_devtools_style_names_and_type_redaction():
    call = mcp.parse({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                      "params": {"name": "type", "arguments": {"element": "#pw", "ref": "s2e1", "text": "Hunter2!"}}})
    assert call and call.kind is Kind.TYPE and "Hunter2!" not in call.detail
    nav = mcp.parse({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                     "params": {"name": "navigate", "arguments": {"url": "https://a.test/cb?code=SECRET99"}}})
    assert nav and nav.kind is Kind.NAVIGATE and "SECRET99" not in nav.target
    assert mcp.parse({"jsonrpc": "2.0", "id": 6, "method": "tools/list"}) is None


def test_mcp_scanner_recovery_and_agent_click_correlation():
    import json
    call = {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "browser_click", "arguments": {"element": "Login button", "ref": "s1e3"}}}
    blob = b"zz" + json.dumps(call).encode() + b"zz"
    hits = list(MemoryScanner(lambda o, n: blob[o:o + n], [Region(0, len(blob))]).scan())
    assert len(hits) == 1 and hits[0].action.framework == "mcp"

    call_action = hits[0].action
    call_action.timestamp_ms = 1700000000000
    click_action = Action("playwright", "call", "Locator.click", Kind.CLICK, target="#login", timestamp_ms=1700000001500)
    call_rec = EvidenceRecord(42, "python.exe", 0x10, call_action)
    click_rec = EvidenceRecord(42, "python.exe", 0x20, click_action)
    pairs = mcp.correlate_agent_intent([call_rec, click_rec])
    assert len(pairs) == 1
    assert "agent_correlated" in click_action.flags
    assert "Login button" in click_action.detail
