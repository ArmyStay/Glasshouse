import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "plugins"))

from glasshouse.parsers import cdp
from glasshouse.parsers.cdp_protocol import COMMANDS, EVENTS, KNOWN_METHODS, PROTOCOL_VERSION
from glasshouse.parsers.model import Kind, Risk


def test_generated_table_covers_the_official_protocol():
    assert len(COMMANDS) > 500 and len(EVENTS) > 150
    assert KNOWN_METHODS == set(COMMANDS) | set(EVENTS)
    for sample in ("Page.navigate", "Storage.getCookies", "Target.sendMessageToTarget",
                   "Inspector.detached", "Fetch.enable", "Extensions.loadUnpacked"):
        assert sample in KNOWN_METHODS, sample
        assert PROTOCOL_VERSION


def test_risk_table_cannot_drift_from_the_protocol_definition():
    # Every hand-tuned entry must name a real protocol method: the old hand
    # table grew entries that never existed (Autofill.getCreditCards,
    # Network.setRequestInterception, DOM.getInnerHTML, ...) and missed real
    # ones, and nothing caught it.
    for method in cdp._RULES:
        assert method in KNOWN_METHODS, f"{method} is not an official CDP method"


def test_names_absent_from_the_protocol_are_rejected():
    assert cdp.parse({"id": 4, "method": "Fake.run", "params": {}}) is None
    assert cdp.parse({"id": 4, "method": "Page.nonexistent", "params": {}}) is None
    assert cdp.parse({"id": 4, "method": "Storage.getCreditCards", "params": {}}) is None


def test_official_methods_outside_the_risk_table_are_classified_not_dropped():
    box = cdp.parse({"id": 1, "method": "DOM.getBoxModel", "params": {"nodeId": 3}})
    assert box is not None and "heuristic_classification" in box.flags
    assert box.confidence < 1.0
    track = cdp.parse({"id": 2, "method": "Storage.trackCacheStorageForOrigin", "params": {}})
    assert track and track.kind is Kind.READ_STORAGE and track.risk is Risk.HIGH
    assert "heuristic_classification" in track.flags
