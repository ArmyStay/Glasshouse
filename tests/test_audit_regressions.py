import json

from glasshouse.parsers import cdp, mcp, playwright
from glasshouse.parsers.attribution import classify_process
from glasshouse.parsers.model import Action, Kind
from glasshouse.parsers.pairing import pair_responses
from glasshouse.parsers.redact import sanitize_text
from glasshouse.parsers.rules import EvidenceRecord, _site
from glasshouse.parsers.scan import MemoryScanner, Region, coverage_record


def test_scripts_and_keypresses_do_not_disclose_values():
    for expression in ("document.querySelector('input').value='Hunter2!'", "JSON.stringify({u:'alice',p:'Hunter2!'})"):
        action = cdp.parse({"id": 1, "method": "Runtime.evaluate", "params": {"expression": expression}})
        assert 'Hunter2!' not in action.detail and 'Hunter2!' not in action.target
    pw = playwright.parse({"id": 1, "guid": "page@1", "metadata": {"apiName": "keyboard.press"}, "params": {"key": "H"}})
    assert pw.detail == '[REDACTED:key]'
    tool = mcp.parse({"method": "tools/call", "params": {"name": "browser_press_key", "arguments": {"key": "H"}}})
    assert tool.detail == '[REDACTED:key]'


def test_ambiguous_response_cannot_overwrite_cdp_outcome():
    c = Action('cdp', 'command', 'Storage.getCookies', Kind.READ_COOKIES, message_id=7)
    pw = Action('playwright', 'call', 'page.click', Kind.CLICK, message_id=7, session='frame@1')
    response = cdp.responses.parse({'id': 7, 'error': {'code': -1, 'message': 'bad'}})
    records = [EvidenceRecord(1, 'node', n, a) for n, a in enumerate((c, pw, response))]
    assert pair_responses(records) == 0
    assert c.outcome is None and pw.outcome is None
    assert 'response_transport_unverified' in response.flags


def test_mixed_utf16_after_zero_padding_at_odd_address():
    raw = json.dumps({'id': 2, 'method': 'Storage.getCookies', 'params': {}}).encode('utf-16le')
    blob = b'x' + b'\0' * (1024 * 1024) + raw + b'\0' * 64 + b'{"id":3,"method":"Page.navigate","params":{"url":"https://example.com"}}'
    hits = list(MemoryScanner(lambda o, n: blob[o:o+n], [Region(0, len(blob))]).scan())
    assert {h.action.method for h in hits} == {'Storage.getCookies', 'Page.navigate'}
    assert any(h.offset == 1024 * 1024 + 1 for h in hits)


def test_psl_and_display_controls():
    assert _site('http://10.0.0.1') != _site('http://192.168.0.1')
    assert _site('https://host.example.') == _site('https://host.example')
    assert _site('https://evil.github.io') != _site('https://good.github.io')
    assert _site('https://attacker.s3.amazonaws.com') != _site('https://victim.s3.amazonaws.com')
    assert '\u202e' not in sanitize_text('safe\u202eevil')


def test_untimed_mcp_exact_navigation_is_only_possible_intent():
    call = mcp.parse({'method': 'tools/call', 'params': {'name': 'browser_navigate', 'arguments': {'url': 'https://example.com'}}})
    nav = Action('playwright', 'call', 'page.goto', Kind.NAVIGATE, target='https://example.com')
    records = [EvidenceRecord(1, 'node', 1, call), EvidenceRecord(1, 'node', 2, nav)]
    assert len(mcp.correlate_agent_intent(records)) == 1
    assert 'possible_agent_intent_exact_target' in nav.flags


def test_cbor_blind_spot_is_identified():
    classification = classify_process('chrome.exe', 'chrome.exe --remote-debugging-pipe=cbor')
    assert 'binary_cbor_transport_not_carved' in classification.evidence


def test_utf16_unicode_values_survive_recovery():
    message = json.dumps({'id': 2, 'method': 'Page.navigate', 'params': {'url': 'https://example.com/தமிழ்'}}, ensure_ascii=False)
    blob = b'ASCII heap' * 100 + message.encode('utf-16le') + b'\x00' * 64
    hits = list(MemoryScanner(lambda o, n: blob[o:o+n], [Region(0, len(blob))]).scan())
    assert len(hits) == 1 and 'தமிழ்' in hits[0].action.target


def test_untagged_response_not_paired_even_when_only_one_command_is_recovered():
    c = Action('cdp', 'command', 'Storage.getCookies', Kind.READ_COOKIES, message_id=7)
    response = cdp.responses.parse({'id': 7, 'result': {}})
    assert pair_responses([EvidenceRecord(1, 'node', 1, c), EvidenceRecord(1, 'node', 2, response)]) == 0
    assert c.outcome is None


def test_lifecycle_tree_links_context_and_frame_without_cross_context_join():
    from glasshouse.parsers import pw_lifecycle
    from glasshouse.parsers.rules import find_new_origin_after_sensitive
    def create(parent, child, typ, offset):
        action = pw_lifecycle.parse({'guid': parent, 'method': '__create__', 'params': {'guid': child, 'type': typ}})
        return EvidenceRecord(10, 'node', offset, action)
    lifecycle = [create('browser@a', 'context@1', 'BrowserContext', 1),
                 create('context@1', 'page@1', 'Page', 2),
                 create('page@1', 'frame@1', 'Frame', 3),
                 create('browser@a', 'context@2', 'BrowserContext', 4)]
    nav = Action('playwright', 'call', 'page.goto', Kind.NAVIGATE, target='https://portal.example', session='frame@1', timestamp_ms=1000)
    read = Action('playwright', 'call', 'context.cookies', Kind.READ_COOKIES, session='context@1', timestamp_ms=2000)
    exit = Action('playwright', 'call', 'page.goto', Kind.NAVIGATE, target='https://other.example', session='frame@1', timestamp_ms=3000)
    calls = [EvidenceRecord(10, 'node', 10+i, a) for i, a in enumerate((nav, read, exit))]
    assert len(find_new_origin_after_sensitive(lifecycle + calls)) == 1
    read.session = 'context@2'
    assert not find_new_origin_after_sensitive(lifecycle + calls)
    read.session = 'context@1'
    conflicting = create('context@2', 'frame@1', 'Frame', 5)
    assert not find_new_origin_after_sensitive(lifecycle + [conflicting] + calls)


def test_bidi_carves_spec_shapes_without_cross_protocol_pairing():
    from glasshouse.parsers import bidi
    commands = [
        {'id': 1, 'method': 'browsingContext.navigate', 'params': {'context': 'C', 'url': 'https://example.com'}},
        {'id': 2, 'method': 'storage.getCookies', 'params': {}},
        {'type': 'success', 'id': 2, 'result': {}},
    ]
    blob = b' '.join(json.dumps(obj).encode() for obj in commands)
    hits = list(MemoryScanner(lambda o, n: blob[o:o+n], [Region(0, len(blob))]).scan())
    assert [hit.action.framework for hit in hits] == ['bidi'] * 3
    assert hits[1].action.kind == Kind.READ_COOKIES
    assert hits[2].action.outcome == 'result'
    assert bidi.parse({'id': 1, 'method': 'bad.fake', 'params': {}}) is None


def test_anchor_budget_truncates_visibly_and_cannot_starve_another_parser():
    # A region whose own anchor budget is spent stops early and reports it.
    blob = b' '.join(b'{"id":1,"method":"Storage.getCookies","params":{}}' for _ in range(1030))
    scanner = MemoryScanner(lambda o, n: blob[o:o+n], [Region(0, len(blob))])
    list(scanner.scan())
    assert scanner.stats['truncated_regions'] == 1
    assert 'scan truncated' in coverage_record([scanner.stats])['detail']
    # Page text full of playwright-shaped anchors used to consume the single
    # shared budget and stop the region before the real CDP record was parsed.
    spray = b' '.join(b'"apiName":"page_' + str(i).encode() + b'"' for i in range(1030))
    real = b'{"id":7,"method":"Page.navigate","params":{"url":"https://example.com"}}'
    blob = spray + b' ' + real
    scanner = MemoryScanner(lambda o, n: blob[o:o+n], [Region(0, len(blob))])
    hits = list(scanner.scan())
    assert [h.action.method for h in hits] == ['Page.navigate']
    assert scanner.stats['anchors_dropped_by_parser']['playwright'] > 0
    assert scanner.stats['anchor_budget_exhausted'] is True
    assert coverage_record([scanner.stats])['anchor_budget_exhausted'] is True


def test_unicode_escaped_mcp_anchor_is_recovered():
    message = (b'{"\\u006dethod":"tools/call","id":1,"params":{"name":"browser_navigate",'
               b'"arguments":{"url":"https://example.com"}}}')
    hits = list(MemoryScanner(lambda o, n: message[o:o+n], [Region(0, len(message))]).scan())
    assert [h.action.framework for h in hits] == ['mcp']
    assert hits[0].action.target == 'https://example.com'


def test_renderer_flagged_hit_is_never_correlated_with_agent_intent():
    call = mcp.parse({'method': 'tools/call', 'params': {'name': 'browser_click',
                     'arguments': {'element': 'Login', 'wallTime': 1_700_000_000_000}}})
    page = Action('cdp', 'command', 'Input.dispatchMouseEvent', Kind.CLICK,
                  timestamp_ms=1_700_000_000_000)
    page.add_flag('task_toolbar_playwright')
    page.add_flag('renderer_content_may_be_untrusted')
    records = [EvidenceRecord(1, 'chrome', 1, call), EvidenceRecord(2, 'chrome', 2, page)]
    assert mcp.correlate_agent_intent(records) == []
    assert 'agent_correlated' not in page.flags


def test_equally_close_agent_intent_candidates_are_marked_ambiguous():
    call = mcp.parse({'method': 'tools/call', 'params': {'name': 'browser_click',
                     'arguments': {'element': 'Login', 'wallTime': 1_700_000_000_000}}})
    first = Action('cdp', 'command', 'Input.dispatchMouseEvent', Kind.CLICK, timestamp_ms=1_700_000_000_010)
    second = Action('cdp', 'command', 'Input.dispatchMouseEvent', Kind.CLICK, timestamp_ms=1_700_000_000_020)
    records = [EvidenceRecord(1, 'chrome', 1, call),
               EvidenceRecord(1, 'chrome', 2, first), EvidenceRecord(1, 'chrome', 3, second)]
    assert mcp.correlate_agent_intent(records) == []
    assert 'agent_correlation_ambiguous' in call.flags
    assert 'agent_correlated' not in first.flags and 'agent_correlated' not in second.flags


def test_odd_offset_utf16_message_is_not_lost_to_misalignment():
    message = json.dumps({'id': 31, 'method': 'Page.navigate',
                          'params': {'url': 'https://odd.example/path'}}).encode('utf-16le')
    blob = b'Q' + message + b'\x00' * 32
    hits = list(MemoryScanner(lambda o, n: blob[o:o+n], [Region(0, len(blob))]).scan())
    assert len(hits) == 1
    assert hits[0].action.target == 'https://odd.example/path'
    assert hits[0].offset == 1
