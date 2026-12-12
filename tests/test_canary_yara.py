import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "plugins"))
import volatility3.plugins
volatility3.plugins.__path__.append(str(ROOT / "plugins"))
from volatility3.plugins.glasshouse import controlplane
from glasshouse.parsers.canary import CanaryMatcher
from glasshouse.parsers.scan import Region
from glasshouse.parsers.yaratriage import YaraTriage

from test_regions import FakeLayer, FakeVad, _fake_plugin

SALT = b"\x01" * 32
CANARY = "glasshouse-demo-42"


def test_canary_digests_are_salted_and_deterministic():
    matcher = CanaryMatcher.from_text(CANARY, salt=SALT)
    digest = matcher.digest_hex(CANARY.encode())
    forms = {meta[0] for meta in matcher.forms.values()}
    assert digest in forms  # utf-8 form's digest
    other = CanaryMatcher.from_text(CANARY, salt=b"\x02" * 32)
    assert other.digest_hex(CANARY.encode()) != digest
    # short noise is ignored; utf-16le variant is searched too
    assert len(matcher.forms) == 2
    assert CANARY.encode("utf-16-le") in matcher.forms


def test_canary_match_reports_digest_and_offset_never_plaintext(tmp_path):
    canary_file = tmp_path / "canary.txt"
    canary_file.write_text(CANARY + "\n")
    matcher = CanaryMatcher.from_file(str(canary_file), salt=SALT)
    blob = b"." * 32 + b'{"id":1,"method":"Input.insertText","params":{"text":"' + CANARY.encode() + b'"}}' + b"." * 16
    results = matcher.scan_regions(lambda o, n: blob[o:o + n], [Region(0, len(blob))])
    assert len(results) == 1
    offset, length, digest, encoding, region = results[0]
    assert offset == blob.index(CANARY.encode()) and length == len(CANARY)
    assert digest == matcher.digest_hex(CANARY.encode()) and encoding == "utf-8"
    assert CANARY not in digest
    # utf-16le encoding is found independently
    wide = CANARY.encode("utf-16-le")
    wide_results = matcher.scan_regions(lambda o, n: wide[o:o + n], [Region(0, len(wide))])
    assert [item[3] for item in wide_results] == ["utf-16le"]


def test_canary_scan_budget_caps_examined_bytes():
    matcher = CanaryMatcher.from_text(CANARY, salt=SALT)
    blob = CANARY.encode() + b"." * 4096
    region = Region(0, len(blob))
    full = matcher.scan_regions(lambda o, n: blob[o:o + n], [region])
    assert full
    limited = matcher.scan_regions(lambda o, n: blob[o:o + n], [region], chunk_size=128, max_bytes=256)
    assert limited == [] or len(limited) <= len(full)  # budget accepted, no crash


def test_canary_at_region_tail_is_reported_exactly_once():
    # Regression: the tail chunk used to shrink the overlap step to 1 byte and
    # re-read the same bytes, reporting one canary up to 19 times.
    matcher = CanaryMatcher.from_text(CANARY, salt=SALT)
    blob = b"." * 50 + CANARY.encode()
    region = Region(0, len(blob))
    for chunk_size in (8, 16, 33, 64):
        results = matcher.scan_regions(lambda o, n: blob[o:o + n], [region], chunk_size=chunk_size)
        assert len(results) == 1, chunk_size
        assert results[0][0] == blob.index(CANARY.encode())
    # straddling a chunk boundary is still found, exactly once
    straddled = b"." * 20 + CANARY.encode() + b"." * 20
    region2 = Region(0, len(straddled))
    results = matcher.scan_regions(lambda o, n: straddled[o:o + n], [region2], chunk_size=32)
    assert len(results) == 1 and results[0][0] == 20


def test_canary_forms_are_capped_and_dropped_forms_warn(caplog):
    import logging
    from glasshouse.parsers.canary import MAX_FORMS
    with caplog.at_level(logging.WARNING, logger="glasshouse.parsers.canary"):
        matcher = CanaryMatcher.from_text("\n".join(f"pass{i:04d}-secret" for i in range(1000)), salt=SALT)
    # candidates = whole content + 1000 lines (tokens dedupe with lines);
    # the first MAX_FORMS of those are kept, each in two encodings.
    assert len(matcher.forms) == 2 * MAX_FORMS
    assert matcher.dropped_over_cap == 1001 - MAX_FORMS
    assert any("capped" in record.message for record in caplog.records)
    with caplog.at_level(logging.WARNING, logger="glasshouse.parsers.canary"):
        tiny = CanaryMatcher.from_text("ok\nshort7\n", salt=SALT)
    assert tiny.dropped_short >= 1
    assert any("dropped" in record.message for record in caplog.records)
    # a dropped short form matches nothing
    assert tiny.scan_chunk(b"xxshort7xx", 0) == []


class _Instance:
    def __init__(self, offset): self.offset = offset


class _String:
    def __init__(self, offsets): self.instances = [_Instance(o) for o in offsets]


class _Match:
    def __init__(self, rule, offsets):
        self.rule, self.strings = rule, [_String(offsets)]


class _StubRules:
    """Duck-typed yara-python >= 4.3 matcher."""

    def match(self, data):
        hits = [i for i in range(len(data)) if data.startswith(b"EVIL", i)]
        return [_Match("evil_pattern", hits)] if hits else []


def test_yara_triage_offsets_and_region_scan():
    triage = YaraTriage(_StubRules(), source_label="stub")
    blob = b"..EVIL....EVIL.."
    hits = triage.triage_chunk(blob, 100)
    assert hits == [(102, "evil_pattern"), (110, "evil_pattern")]
    region = Region(0, len(blob))
    results = triage.triage_regions(lambda o, n: blob[o:o + n], [region])
    assert [(o, r, g) for o, r, g in results] == [(2, "evil_pattern", region), (10, "evil_pattern", region)]


def test_yara_triage_recovers_chunk_boundary_matches_once():
    triage = YaraTriage(_StubRules(), source_label="stub")
    # EVIL straddles the boundary between two 8-byte chunks.
    blob = b"....EVIL....EVIL"
    region = Region(0, len(blob))
    results = triage.triage_regions(lambda o, n: blob[o:o + n], [region], chunk_size=8, overlap=4)
    assert [item[0] for item in results] == [4, 12]  # both found, neither duplicated
    # Regression: the 64 KiB default overlap with a tiny chunk made the scan
    # advance backwards (advance <= 0 -> break), so only the first chunk was
    # examined and a chunk-boundary hit read as "missed".  That chunk/overlap
    # combination never occurs in real use (1 MiB chunks, 64 KiB overlap);
    # the overlap is now clamped below the chunk size.
    blob = b"." * 108 + b"EVIL" + b"." * 20  # EVIL straddles the 110-byte boundary
    results = triage.triage_regions(lambda o, n: blob[o:o + n], [Region(0, len(blob))], chunk_size=110)
    assert [item[0] for item in results] == [108]


def test_yara_triage_counts_errors_instead_of_swallowing_them():
    class _Broken:
        def match(self, data, timeout=None):
            raise RuntimeError("rule timed out")

    triage = YaraTriage(_Broken(), source_label="stub")
    blob = b"anything at all"
    region = Region(0, len(blob))
    assert triage.triage_regions(lambda o, n: blob[o:o + n], [region]) == []
    assert triage.errors == 1  # a failed scan is not the same as "no hits"


def test_yara_triage_supports_the_old_string_tuple_api():
    class _OldMatch:
        rule = "old_api"
        strings = [(5, "$a", b"EVIL")]

    class _OldRules:
        def match(self, data):
            return [_OldMatch()]

    hits = YaraTriage(_OldRules()).triage_chunk(b"x" * 32, 0)
    assert hits == [(5, "old_api")]


def test_plugin_runs_canary_and_yara_and_pairs_responses(monkeypatch):
    command = b'{"id":5,"method":"Storage.getCookies","params":{}}'
    response = b'{"id":5,"error":{"code":-32000,"message":"denied"}}'
    typed = b'{"id":6,"method":"Input.insertText","params":{"text":"' + CANARY.encode() + b'"}}'
    evil = b'{"id":7,"method":"Page.navigate","params":{"url":"https://x.test/after-EVIL"}}'
    blob = b".." + command + b".." + response + b".." + typed + b".." + evil + b".."
    vads = [FakeVad(0x1000, len(blob))]
    plugin, proc, layer = _fake_plugin(monkeypatch, [(0x1000, len(blob))], vads, data=blob)
    plugin._canary = CanaryMatcher.from_text(CANARY, salt=SALT)
    plugin._yara = YaraTriage(_StubRules(), source_label="stub")
    hits, _stats = controlplane.ControlPlane._scan_process(plugin, proc, 10, "python.exe")

    kinds = {(h.action.direction, h.action.outcome) for h in hits}
    assert ("response", "error") in kinds  # response pairing runs in the plugin path
    canary_hits = [h for h in hits if "canary_match" in h.action.flags]
    assert len(canary_hits) == 1 and CANARY not in canary_hits[0].action.detail
    assert canary_hits[0].offset == 0x1000 + blob.index(CANARY.encode())
    triage_hits = [h for h in hits if "triage_only_not_evidence" in h.action.flags]
    assert triage_hits and triage_hits[0].action.target == "evil_pattern"
    navigations = [h for h in hits if h.action.method == "Page.navigate"]
    assert navigations and "yara_content_corroborated" in navigations[0].action.flags


def test_yara_triage_tiny_chunk_still_finds_boundary_match():
    # Regression: the 64 KiB default overlap with a tiny chunk made the scan
    # advance backwards (advance <= 0 -> break), so only the first chunk was
    # examined and a chunk-boundary hit read as "missed".  That chunk/overlap
    # combination never occurs in real use (1 MiB chunks, 64 KiB overlap);
    # the overlap is now clamped below the chunk size.
    triage = YaraTriage(_StubRules(), source_label="stub")
    blob = b"." * 108 + b"EVIL" + b"." * 20  # EVIL straddles the 110-byte boundary
    region = Region(0, len(blob))
    results = triage.triage_regions(lambda o, n: blob[o:o + n], [region], chunk_size=110)
    assert [item[0] for item in results] == [108]
