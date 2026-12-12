import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugins"))

from glasshouse.parsers.model import Action, Kind, Risk
from glasshouse.parsers.rules import EvidenceRecord, find_new_origin_after_sensitive, find_possible_sensitive_transfer


def record(pid, offset, method, kind, target="", flags=None, framework="cdp"):
    action = Action(framework, "event", method, kind, target=target, flags=flags or [], risk=Risk.HIGH if kind == Kind.READ_COOKIES else Risk.LOW)
    return EvidenceRecord(pid, "node.exe", offset, action)


def test_possible_cross_origin_activity_emits_evidence_and_caveat():
    evidence = [
        record(40, 0x1000, "Page.frameNavigated", Kind.NAVIGATE, "https://portal.example/home"),
        record(40, 0x2000, "Runtime.evaluate", Kind.EVALUATE, flags=["cookie_access"]),
        record(40, 0x3000, "Network.requestWillBeSent", Kind.NETWORK, "https://collector.example/ingest"),
    ]
    findings = find_possible_sensitive_transfer(evidence)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "possible_sensitive_cross_origin_activity"
    assert finding.pid == 40 and finding.evidence_offsets == (0x1000, 0x2000, 0x3000)
    assert finding.confidence < 0.5 and "not timestamps" in finding.caveat


def test_wall_time_sequence_finds_new_origin_after_sensitive_read():
    nav = record(8, 0x100, "Page.goto", Kind.NAVIGATE, "https://portal.example/", framework="playwright")
    nav.action.timestamp_ms = 1000
    read = record(8, 0x200, "BrowserContext.cookies", Kind.READ_COOKIES, framework="playwright")
    read.action.timestamp_ms = 2000
    moved = record(8, 0x300, "Page.goto", Kind.NAVIGATE, "https://collector.example/", framework="playwright")
    moved.action.timestamp_ms = 3000
    findings = find_new_origin_after_sensitive([nav, read, moved])
    assert len(findings) == 1
    assert findings[0].rule_id == "new_origin_after_sensitive"
    assert findings[0].timestamp_ms == 3000
    assert "Ordered by wall-clock" in findings[0].caveat


def test_unstamped_cdp_records_do_not_claim_temporal_order():
    records = [
        record(9, 1, "Page.navigate", Kind.NAVIGATE, "https://portal.example/"),
        record(9, 2, "Storage.getCookies", Kind.READ_COOKIES),
        record(9, 3, "Page.navigate", Kind.NAVIGATE, "https://collector.example/"),
    ]
    assert find_new_origin_after_sensitive(records) == []


def test_same_origin_or_different_process_does_not_trigger():
    same_origin = [
        record(1, 10, "Page.navigate", Kind.NAVIGATE, "https://portal.example/home"),
        record(1, 20, "Storage.getCookies", Kind.READ_COOKIES),
        record(1, 30, "Network.requestWillBeSent", Kind.NETWORK, "https://portal.example/api"),
    ]
    assert find_possible_sensitive_transfer(same_origin) == []
    different_process = [same_origin[0], same_origin[1], record(2, 30, "Network.requestWillBeSent", Kind.NETWORK, "https://collector.example/")]
    assert find_possible_sensitive_transfer(different_process) == []


def test_requires_all_three_categories_in_local_offset_window():
    records = [
        record(5, 0x1000, "Page.navigate", Kind.NAVIGATE, "https://portal.example/"),
        record(5, 0x2000, "Runtime.evaluate", Kind.EVALUATE, flags=["storage_access"]),
        record(5, 0x9000000, "Network.requestWillBeSent", Kind.NETWORK, "https://collector.example/"),
    ]
    assert find_possible_sensitive_transfer(records, max_offset_span=0x10000) == []
    assert find_possible_sensitive_transfer(records, max_offset_span=0x10000000)


def test_rejects_invalid_span():
    try:
        find_possible_sensitive_transfer([], max_offset_span=-1)
    except ValueError as error:
        assert "non-negative" in str(error)
    else:
        raise AssertionError("negative span must be rejected")


def test_screenshot_loop_does_not_saturate_the_sensitive_transfer_rule():
    from glasshouse.parsers.model import Kind
    nav = record(50, 0x1000, "Page.frameNavigated", Kind.NAVIGATE, "https://portal.example/home")
    shots = [record(50, 0x1100 + index, "Page.captureScreenshot", Kind.SCREENSHOT)
             for index in range(40)]
    request = record(50, 0x9000, "Network.requestWillBeSent", Kind.NETWORK,
                     "https://collector.example/ingest")
    assert find_possible_sensitive_transfer([nav] + shots + [request]) == []
    # A cookie read still completes the sequence.
    read = record(50, 0x2000, "Storage.getCookies", Kind.READ_COOKIES)
    findings = find_possible_sensitive_transfer([nav, read, request])
    assert len(findings) == 1
