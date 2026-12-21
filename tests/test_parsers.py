import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugins"))
from glasshouse.parsers import cdp, playwright
from glasshouse.parsers.scan import MemoryScanner, Region
from glasshouse.parsers.model import Kind, Risk
from glasshouse.parsers.redact import redact_text, redact_url
from http.server import ThreadingHTTPServer
from threading import Thread
from urllib.request import urlopen
from urllib.error import HTTPError
from demo.canary_server import Handler


def test_cdp_validates_and_redacts():
    action = cdp.parse({"id": 4, "method": "Input.insertText", "params": {"text": "Hunter2!"}})
    assert action and action.kind is Kind.TYPE and action.detail != "Hunter2!"
    empty_event = cdp.parse({"method": "Inspector.detached"})
    assert empty_event and empty_event.direction == "event"
    assert cdp.parse({"method": "Inspector.detached", "params": None}) is None
    assert cdp.parse({"id": 4, "method": "Fake.run", "params": {}}) is None
    assert cdp.parse({"id": 4, "method": "Page.navigate", "params": {}, "result": {}}) is None


def test_cdp_key_event_redaction_and_navigation_event_url():
    key = cdp.parse({"id": 3, "method": "Input.dispatchKeyEvent", "params": {"type": "keyDown", "text": "s"}})
    assert key and key.kind is Kind.TYPE and key.detail == "[REDACTED:typed-input len=1]"
    nav = cdp.parse({"method": "Page.frameNavigated", "params": {"frame": {"url": "https://example.test/login?token=abc", "name": "login"}}})
    assert nav and nav.target == "https://example.test/login?token=[REDACTED]"
    assert nav.detail == "login"


def test_playwright_eval_marks_sensitive_api_and_masks_selectorless_input():
    evaluation = playwright.parse({"metadata": {"apiName": "Page.evaluate", "wallTime": 1700000000000},
                                  "params": {"expression": "() => document.cookie"}})
    assert evaluation and evaluation.risk is Risk.HIGH and "cookie_access" in evaluation.flags
    typed = playwright.parse({"metadata": {"apiName": "Keyboard.insertText"}, "params": {"text": "demo-secret"}})
    assert typed and typed.detail == "[REDACTED:typed-input len=11]"


def test_playwright_python_snake_case_api_names():
    base = {"metadata": {"wallTime": 1700000000000}, "params": {}}
    expected = {
        "Browser.new_context": Kind.LIFECYCLE,
        "BrowserContext.new_page": Kind.LIFECYCLE,
        "BrowserContext.new_cdp_session": Kind.ATTACH,
    }
    for api_name, kind in expected.items():
        action = playwright.parse({**base, "metadata": {**base["metadata"], "apiName": api_name}})
        assert action and action.kind is kind and action.confidence == 1.0


def test_sensitive_eval_flags_and_wall_time():
    action = cdp.parse({"method": "Network.requestWillBeSent", "params": {"request": {"url": "https://example.test"}, "wallTime": 1700000000.25, "timestamp": 22.5}})
    assert action and action.timestamp_ms == 1700000000250
    action = cdp.parse({"id": 2, "method": "Runtime.evaluate", "params": {"expression": "document.cookie"}})
    assert action and action.risk is Risk.HIGH and "cookie_access" in action.flags
    action = cdp.parse({"id": 3, "method": "Runtime.callFunctionOn", "params": {"functionDeclaration": "function(){ return document.cookie }"}})
    assert action and action.detail == "[REDACTED:script]" and "cookie_access" in action.flags
    target = cdp.parse({"method": "Target.attachedToTarget", "params": {"targetInfo": {"type": "page", "url": "https://example.test"}}})
    assert target and target.target == "https://example.test" and target.detail == "page"
    headers = cdp.parse({"id": 4, "method": "Network.setExtraHTTPHeaders", "params": {"headers": {"Authorization": "super-secret", "X-Demo": "ok"}}})
    assert headers and "Authorization" in headers.detail and "super-secret" not in headers.detail


def test_playwright_metadata_and_password_field_redaction():
    item = {"id": 12, "guid": "g1", "metadata": {"apiName": "Locator.fill", "wallTime": 1700000000000, "location": {"file": "agent.js", "line": 8}}, "params": {"selector": "input[name=password]", "value": "secret"}}
    action = playwright.parse(item)
    assert action and action.kind is Kind.TYPE and action.timestamp_ms == 1700000000000
    assert action.source == "[PATH]/agent.js:8" and action.detail != "secret"
    assert playwright.parse({**item, "metadata": {**item["metadata"], "internal": True}}) is None


def test_password_short_field_hint_is_redacted():
    item = {"metadata": {"apiName": "Page.fill"}, "params": {"selector": "#pw", "value": "Hunter2!"}}
    action = playwright.parse(item)
    assert action and action.detail == "[REDACTED:typed-into-sensitive-field len=8]"


def test_url_redaction_handles_sensitive_query_fields():
    assert redact_url("https://example.test/?user=alice&pw=hunter2&view=home") == "https://example.test/?user=alice&pw=[REDACTED]&view=home"
    assert redact_url("https://example.test/cb#access_token=secret-value&state=ok") == "https://example.test/cb#access_token=[REDACTED]&state=ok"


def test_javascript_and_file_paths_redact_arbitrary_secrets_and_user_dirs():
    from glasshouse.parsers.redact import redact_path
    assert "pw=[REDACTED]" in redact_text('fetch("https://example.test/?pw=secret-value")')
    assert redact_path(r"C:\\Users\\alice\\Documents\\private.txt") == "[PATH]/private.txt"
    screenshot = playwright.parse({"metadata": {"apiName": "Page.screenshot"}, "params": {"path": r"C:\\Users\\alice\\shot.png"}})
    assert screenshot and screenshot.target == "[PATH]/shot.png"


def test_scanner_cdp_playwright_and_static_decoy():
    blob = b'junk {"id":1,"method":"Page.navigate","params":{"url":"https://example.test"}}\x00' + b'{"id":2,"guid":"g","metadata":{"apiName":"Page.goto","wallTime":1700000000000},"params":{"url":"https://example.test"}}' + b' Page.navigate\x00Input.insertText\x00Runtime.callFunctionOn\x00'
    hits = list(MemoryScanner(lambda off, size: blob[off:off+size], [Region(0, len(blob))], chunk_size=4096, overlap=64).scan())
    assert len(hits) == 2
    assert {h.action.framework for h in hits} == {"cdp", "playwright"}


def test_string_table_method_names_without_json_framing_are_rejected():
    blob = b"Page.navigate\x00Input.insertText\x00Runtime.evaluate\x00Network.requestWillBeSent\x00"
    scanner = MemoryScanner(lambda o, n: blob[o:o+n], [Region(0, len(blob))], chunk_size=128, overlap=16)
    assert list(scanner.scan()) == []
    assert scanner.stats["hits"] == 0


def test_truncated_json_and_deeply_nested_braces_do_not_crash():
    truncated = b'prefix {"id":3,"method":"Page.navigate","params":{"url":"https://broken.test'
    assert list(MemoryScanner(lambda o, n: truncated[o:o+n], [Region(0, len(truncated))],
                              chunk_size=48, overlap=16).scan()) == []
    deep = b'{"id":5,"method":"Page.navigate","params":' + b'{"x":' * 1100 + b'0' + b'}' * 1100 + b'}'
    scanner = MemoryScanner(lambda o, n: deep[o:o+n], [Region(0, len(deep))], chunk_size=len(deep) + 1,
                            overlap=0)
    assert list(scanner.scan()) == []


def test_nesting_depth_cap_is_deterministic_across_interpreters():
    # CPython's JSON decoder raises RecursionError on deep nesting before 3.12
    # and parses it fine from 3.12 on; scanner verdicts must not depend on the
    # interpreter. Anything past the explicit depth cap is not a message.
    def wrapped(depth):
        return (b'{"id":5,"method":"Page.navigate","params":' + b'{"x":' * depth + b'0' +
                b'}' * depth + b'}')

    small = wrapped(8)
    assert list(MemoryScanner(lambda o, n: small[o:o + n], [Region(0, len(small))]).scan()) != []
    for depth in (65, 200, 1100):
        blob = wrapped(depth)
        assert list(MemoryScanner(lambda o, n: blob[o:o + n],
                                  [Region(0, len(blob))]).scan()) == [], depth


def test_json_anchor_with_wrong_shape_is_rejected():
    wrong_shape = b'{"id":3,"method":"Page.navigate","params":[]}'
    scanner = MemoryScanner(lambda o, n: wrong_shape[o:o+n], [Region(0, len(wrong_shape))])
    assert list(scanner.scan()) == []
    assert scanner.stats["rejected_candidates"]["cdp"] >= 1


def test_chunk_boundary_messages_are_recovered_once():
    # A message split across the overlap window ...
    message = b'{"id":88,"method":"Page.navigate","params":{"url":"https://overlap.test"}}'
    blob = b"X" * 100 + message + b"Y" * 80
    hits = list(MemoryScanner(lambda o, n: blob[o:o+n], [Region(0, len(blob))],
                              chunk_size=128, overlap=64).scan())
    assert len(hits) == 1
    assert hits[0].offset == 100 and hits[0].action.message_id == 88
    # ... and one record straddling a chunk boundary are each seen exactly once.
    first = b"A" * 60 + b'{"id":7,"method":"Page.navigate","params":{"url":"https://crossing.test"}}'
    second = b"B" * 70 + b'{"id":8,"method":"Page.reload","params":{}}'
    blob = first + b"X" * 15 + second
    hits = list(MemoryScanner(lambda off, size: blob[off:off+size], [Region(0, len(blob))],
                              chunk_size=128, overlap=96).scan())
    assert len(hits) == 2
    assert {hit.action.message_id for hit in hits} == {7, 8}


def test_scanner_recovers_large_object_crossing_chunk_boundary():
    payload = b'{"id":99,"method":"Page.navigate","params":{"url":"https://example.test/' + b"A" * 200_000 + b'"}}'
    boundary = 512 * 1024
    blob = b"X" * (boundary - 100_000) + payload + b"Y" * 50_000
    hits = list(MemoryScanner(lambda o, n: blob[o:o+n], [Region(0, len(blob))],
                              chunk_size=boundary, overlap=256 * 1024).scan())
    assert len(hits) == 1
    assert hits[0].action.message_id == 99
    assert hits[0].offset == boundary - 100_000


def test_scanner_does_not_double_report_nested_playwright_cdp_payload():
    import json
    frame = {"id": 13, "guid": "session", "metadata": {"apiName": "CDPSession.send", "wallTime": 1700000000000},
             "params": {"method": "Page.captureScreenshot", "params": {"format": "png"}}}
    blob = b"prefix" + json.dumps(frame).encode() + b"suffix"
    hits = list(MemoryScanner(lambda o, n: blob[o:o+n], [Region(0, len(blob))]).scan())
    assert len(hits) == 1
    assert hits[0].action.framework == "playwright"
    assert hits[0].action.method == "Page.captureScreenshot"
    assert hits[0].offset == blob.index(b"{")


def test_private_regions_only_by_default_and_shared_opt_in():
    blob = b'{"id":1,"method":"Page.navigate","params":{}}'
    region = Region(0, len(blob), private=False)
    assert list(MemoryScanner(lambda o, n: blob[o:o+n], [region]).scan()) == []
    assert len(list(MemoryScanner(lambda o, n: blob[o:o+n], [region], include_shared=True).scan())) == 1


def test_scanner_counts_json_finder_failures(monkeypatch):
    from glasshouse.parsers import scan
    class BrokenFinder:
        def __init__(self, *args, **kwargs):
            pass
        def find(self, *args, **kwargs):
            raise ValueError("synthetic decode failure")
    monkeypatch.setattr(scan, "JsonObjectFinder", BrokenFinder)
    blob = b'{"id":1,"method":"Page.navigate","params":{}}'
    scanner = MemoryScanner(lambda o, n: blob[o:o+n], [Region(0, len(blob))])
    assert list(scanner.scan()) == []
    assert scanner.stats["finder_errors"] == 1


def test_scanner_reports_skipped_regions_and_inaccessible_reads():
    def failing_read(offset, size):
        raise OSError("synthetic read failure")
    scanner = MemoryScanner(failing_read, [Region(0, 16), Region(16, 16, private=False), Region(32, 100)],
                            max_region=32, max_scan=64, include_shared=False, chunk_size=16, overlap=4)
    assert list(scanner.scan()) == []
    assert scanner.stats["bytes_read_errors"] >= 1
    assert scanner.stats["bytes_skipped_shared"] == 16
    assert scanner.stats["bytes_skipped_over_budget"] == 36


def test_region_budget_scans_head_and_tail_not_only_the_head():
    chunk = 128
    middle = b'{"id":92,"method":"Page.reload","params":{}}'
    tail = b'{"id":91,"method":"Page.navigate","params":{}}'
    # [head window][middle: unscanned][tail window]
    blob = (b"X" * (chunk + 8) + middle + b"Y" * (chunk - 8 - len(middle) - 60)
            + b"Z" * 60 + tail + b"W" * (chunk - len(tail)))
    region = Region(0, len(blob))
    full = MemoryScanner(lambda o, n: blob[o:o+n], [region], chunk_size=chunk, overlap=0,
                         max_region=chunk, max_scan=chunk * 3)
    assert [hit.action.message_id for hit in full.scan()] == [92, 91]
    assert full.stats["bytes_scanned"] == len(blob)
    limited = MemoryScanner(lambda o, n: blob[o:o+n], [region], chunk_size=chunk, overlap=0,
                            max_region=chunk, max_scan=chunk * 2)
    found = {hit.action.message_id for hit in limited.scan()}
    assert found == {91}                       # tail recovered, middle skipped
    assert limited.stats["tail_window_scanned"] is True
    assert limited.stats["bytes_scanned"] == chunk * 2      # head and tail counted once
    assert limited.stats["bytes_skipped_over_budget"] == len(blob) - chunk * 2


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


def test_canary_server_caps_concurrent_connections(monkeypatch):
    from demo.canary_server import MAX_CONNECTIONS, BoundedServer

    class FakeRequest:
        closed = False
        def close(self):
            self.closed = True
        def shutdown(self, how):
            pass

    server = BoundedServer(("127.0.0.1", 0), Handler, bind_and_activate=False)
    admitted = []
    monkeypatch.setattr(ThreadingHTTPServer, "process_request",
                        lambda self, request, address: admitted.append(request))
    for _ in range(MAX_CONNECTIONS):
        server.process_request(FakeRequest(), ("x", 0))
    assert len(admitted) == MAX_CONNECTIONS
    over = FakeRequest()
    server.process_request(over, ("x", 0))       # over the cap: dropped, no thread
    assert len(admitted) == MAX_CONNECTIONS and over.closed
    server.shutdown_request(FakeRequest())       # a slot frees up ...
    server.process_request(FakeRequest(), ("x", 0))
    assert len(admitted) == MAX_CONNECTIONS + 1  # ... and admission resumes


def test_scanner_rejects_malformed_json_and_honors_region_cap():
    malformed = b'{"id":1,"method":"Page.navigate","params":{"url":"unterminated}'
    assert list(MemoryScanner(lambda o, n: malformed[o:o+n], [Region(0, len(malformed))]).scan()) == []
    valid = b'{"id":1,"method":"Page.navigate","params":{}}'
    large = MemoryScanner(lambda o, n: valid[o:o+n], [Region(0, len(valid))], max_region=1)
    assert len(list(large.scan())) == 1  # max_region is diagnostic, never a silent drop
    limited = MemoryScanner(lambda o, n: valid[o:o+n], [Region(0, len(valid))], max_scan=1)
    assert list(limited.scan()) == []
    assert limited.stats["bytes_skipped_over_budget"] == len(valid) - 1


def test_malformed_message_fields_are_guarded_not_crashed():
    # Regression: "request":"x" raised AttributeError and "headers":null
    # raised TypeError; the scanner swallowed both and dropped the message.
    weird = cdp.parse({"id": 1, "method": "Network.requestWillBeSent",
                       "params": {"request": "x", "response": 7}})
    assert weird is not None and weird.target == "" and weird.method == "Network.requestWillBeSent"
    weird2 = cdp.parse({"id": 2, "method": "Network.responseReceivedExtraInfo",
                        "params": {"headers": None}})
    assert weird2 is not None and weird2.detail == "headers="
    weird3 = cdp.parse({"id": 3, "method": "Network.setExtraHTTPHeaders", "params": {"headers": "x"}})
    assert weird3 is not None


def test_classify_unreadable_reasons_match_the_layer_taxonomy():
    from volatility3.framework import exceptions
    from glasshouse.parsers.scan import classify_unreadable
    assert classify_unreadable(exceptions.SwappedInvalidAddressException("l", 0, 12, 0x800, 42)) == "paged-out"
    assert classify_unreadable(exceptions.PagedInvalidAddressException("l", 0, 12, 0)) == "demand-zero"
    assert classify_unreadable(exceptions.PagedInvalidAddressException("l", 0, 12, 0x400)) == "transition"
    assert classify_unreadable(exceptions.InvalidAddressException("l", 0)) == "unmapped"
    assert classify_unreadable(ValueError("boom")) == "error"


def test_scanner_counts_unreadable_bytes_by_reason():
    from volatility3.framework import exceptions
    from glasshouse.parsers.scan import MemoryScanner, Region

    def read(off, length):
        if off == 0:
            raise exceptions.SwappedInvalidAddressException("l", off, 12, 0x800, 42)
        if off == 4096:
            raise exceptions.PagedInvalidAddressException("l", off, 12, 0)
        raise exceptions.InvalidAddressException("l", off)

    scanner = MemoryScanner(read, [Region(0, 3 * 4096)], chunk_size=4096, overlap=0)
    list(scanner.scan())
    assert scanner.stats["bytes_read_errors"] == 3 * 4096
    assert scanner.stats["bytes_unreadable_by_reason"] == {
        "paged-out": 4096, "demand-zero": 4096, "unmapped": 4096}


def test_coverage_summary_and_record_share_the_same_totals():
    from glasshouse.parsers.scan import coverage_record, coverage_summary
    totals = coverage_summary([
        {"bytes_scanned": 100, "bytes_unreadable_by_reason": {"paged-out": 30, "unmapped": 10}},
        {"bytes_scanned": 50, "bytes_unreadable_by_reason": {"paged-out": 20}},
        {"bytes_scanned": 0},
    ])
    assert totals == {"scanned": 150, "unreadable": 60,
                      "by_reason": {"paged-out": 50, "unmapped": 10}}
    mib = 1024 * 1024
    stats = [{"bytes_scanned": 300 * mib, "bytes_unmapped": 8 * mib, "bytes_read_errors": 0,
              "bytes_unreadable_by_reason": {"paged-out": 61 * mib, "transition": 19 * mib, "unmapped": 8 * mib,
                                             "mapping_gap_unknown": 13 * 1024 * mib}},
             {"bytes_scanned": 112 * mib, "bytes_unmapped": 0, "bytes_read_errors": 0, "bytes_unreadable_by_reason": {}}]
    record = coverage_record(stats)
    assert record["detail"] == "scanned 412 MiB; 88 MiB unreadable (paged-out 61, transition 19, unmapped 8)"
    assert record["scanned_bytes"] == 412 * mib
    assert record["unreadable_bytes"] == 88 * mib
    assert record["by_reason"] == {"paged-out": 61 * mib, "transition": 19 * mib, "unmapped": 8 * mib}
    assert "mapping gaps" not in record["detail"] and "reserved" not in record["detail"]
    assert "mapping_gap_unknown" not in record["by_reason"]
    assert "reserved_uncommitted_bytes" not in record
    assert coverage_record([]) is None
    assert coverage_record(None) is None


def test_dense_head_does_not_make_the_tail_unreachable():
    chunk = 4096
    spray = b' '.join(b'"apiName":"x_' + str(i).encode() + b'"' for i in range(1030))
    message = b'{"id":77,"method":"Page.navigate","params":{"url":"https://tail.example"}}'
    head = spray + b" " * (64 * 1024 - len(spray))
    middle = b"M" * (128 * 1024)
    tail = b"T" * 4096 + message + b"U" * (64 * 1024 - 4096 - len(message))
    blob = head + middle + tail
    scanner = MemoryScanner(lambda o, n: blob[o:o+n], [Region(0, len(blob))],
                            chunk_size=chunk, overlap=0, max_scan=128 * 1024)
    hits = list(scanner.scan())
    assert [hit.action.message_id for hit in hits] == [77]      # tail reached after a dense head
    assert scanner.stats["tail_window_scanned"] is True
    # The head's playwright budget was spent, but the other parsers still had
    # budget, so reads continued; the dropped anchors are reported either way.
    assert scanner.stats["anchors_dropped_by_parser"]["playwright"] > 0
    assert scanner.stats["truncated_regions"] == 1
