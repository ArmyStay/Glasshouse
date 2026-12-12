import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "plugins"))

from glasshouse.parsers import cdp
from glasshouse.parsers.model import Action, Kind
from glasshouse.parsers.pairing import pair_responses
from glasshouse.parsers.rules import EvidenceRecord, find_new_origin_after_sensitive
from glasshouse.parsers.scan import MemoryScanner, Region


def _cmd(pid, offset, message_id, method, kind, target="", ts=None, session=""):
    action = Action("cdp", "command", method, kind, target=target, session=session, message_id=message_id)
    action.timestamp_ms = ts
    return EvidenceRecord(pid, "node.exe", offset, action)


def test_response_parser_distinguishes_result_and_error():
    ok = cdp.responses.parse({"id": 5, "sessionId": "A", "result": {"cookies": []}})
    assert ok and ok.direction == "response" and ok.outcome == "result" and ok.message_id == 5
    err = cdp.responses.parse({"id": 6, "error": {"code": -32000, "message": "denied"}})
    assert err and err.outcome == "error" and err.method == "CDP.error"
    assert cdp.responses.parse({"id": 1, "method": "Page.navigate", "params": {}}) is None


def test_denied_cookie_read_is_marked_as_an_attempt_not_a_success():
    command = _cmd(7, 0x10, 5, "Storage.getCookies", Kind.READ_COOKIES, session="A")
    response = EvidenceRecord(7, "node.exe", 0x20, cdp.responses.parse({"id": 5, "sessionId": "A", "error": {"code": -32000, "message": "denied"}}))
    assert pair_responses([command, response], trusted_transport=True) == 1
    action = command.action
    assert action.outcome == "error" and "command_error" in action.flags
    assert action.confidence < 1.0
    # And the denied read must not complete a sensitive-access sequence.
    nav = _cmd(7, 0x0, 1, "Page.navigate", Kind.NAVIGATE, "https://portal.example/", ts=1000, session="A")
    moved = _cmd(7, 0x30, 9, "Page.navigate", Kind.NAVIGATE, "https://collector.example/", ts=3000, session="A")
    command.action.timestamp_ms = 2000
    assert find_new_origin_after_sensitive([nav, command, moved]) == []


def test_paired_result_marks_command_successfully():
    command = _cmd(7, 0x10, 5, "Storage.getCookies", Kind.READ_COOKIES, session="A")
    response = EvidenceRecord(7, "node.exe", 0x20, cdp.responses.parse({"id": 5, "sessionId": "A", "result": {"cookies": []}}))
    assert pair_responses([command, response], trusted_transport=True) == 1
    assert command.action.outcome == "result" and "command_error" not in command.action.flags


def test_unstamped_raw_cdp_commands_are_ordered_by_message_id():
    records = [
        _cmd(3, 1, 9, "Page.navigate", Kind.NAVIGATE, "https://collector.example/"),
        _cmd(3, 2, 1, "Page.navigate", Kind.NAVIGATE, "https://portal.example/"),
        _cmd(3, 3, 5, "Storage.getCookies", Kind.READ_COOKIES),
    ]
    findings = find_new_origin_after_sensitive(records)
    assert len(findings) == 1
    assert "message ids" in findings[0].caveat
    assert findings[0].confidence <= 0.5


def test_scanner_recovers_responses_for_pairing():
    command = b'zz{"id":5,"method":"Storage.getCookies","params":{}}zz'
    response = b'zz{"id":5,"error":{"code":-32000,"message":"denied"}}zz'
    blob = command + response
    hits = list(MemoryScanner(lambda o, n: blob[o:o + n], [Region(0, len(blob))]).scan())
    kinds = sorted((hit.action.direction, hit.action.outcome) for hit in hits)
    assert ("command", None) in kinds and ("response", "error") in kinds


def test_handle_proven_transport_pairs_ids_and_flags_trust():
    from glasshouse.parsers.rules import EvidenceRecord
    command = Action("cdp", "command", "Storage.getCookies", Kind.READ_COOKIES, message_id=9)
    denied = cdp.responses.parse({"id": 9, "error": {"code": -32601, "message": "denied"}})
    records = [EvidenceRecord(4412, "python.exe", 1, command),
               EvidenceRecord(4412, "python.exe", 2, denied)]
    assert pair_responses(records, trusted_pids={4412}) == 1
    assert command.outcome == "error" and "command_error" in command.flags
    assert "transport_trusted_by_handle_evidence" in denied.flags
    assert "response_transport_unverified" not in denied.flags
    # A process without proven transport keeps the conservative behaviour.
    other = Action("cdp", "command", "Storage.getCookies", Kind.READ_COOKIES, message_id=9)
    other_denied = cdp.responses.parse({"id": 9, "error": {"code": -1, "message": "denied"}})
    other_records = [EvidenceRecord(7, "node.exe", 1, other),
                     EvidenceRecord(7, "node.exe", 2, other_denied)]
    assert pair_responses(other_records, trusted_pids={4412}) == 0
    assert other.outcome is None
    assert "response_transport_unverified" in other_denied.flags
