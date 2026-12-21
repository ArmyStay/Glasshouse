import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "plugins"))
import volatility3.plugins
volatility3.plugins.__path__.append(str(ROOT / "plugins"))
from volatility3.plugins.glasshouse import controlplane
from glasshouse.parsers.attribution import derive_child_signals, image_from_command
from glasshouse.parsers.model import Action, Kind
from glasshouse.parsers.scan import Hit, Region


class FakeVad:
    def __init__(self, start, size, private=True, path="", protection="PAGE_READWRITE"):
        self.start, self.size, self.private = start, size, private
        self.path, self.protection = path, protection

    def get_start(self): return self.start
    def get_size(self): return self.size
    def get_private_memory(self): return self.private
    def get_file_name(self): return self.path
    def get_protection(self, protect_values, winnt_protections): return self.protection


class FakeVadRoot:
    def __init__(self, vads): self.vads = vads
    def traverse(self): return iter(self.vads)


class FakeLayer:
    """Layer with explicit mapped runs holding `data`; unmapped ranges raise."""

    def __init__(self, mapped, data=b""):
        self.mapped = sorted(mapped)
        self.data = data
        self.reads = []

    def mapping(self, offset, length, ignore_errors=False):
        for seg_start, seg_length in self.mapped:
            lo = max(offset, seg_start)
            hi = min(offset + length, seg_start + seg_length)
            if hi > lo:
                yield (lo, hi - lo, lo, hi - lo, "base")

    def read(self, offset, length, pad=False):
        self.reads.append((offset, length))
        for seg_start, seg_length in self.mapped:
            if seg_start <= offset and offset + length <= seg_start + seg_length:
                rel = offset - seg_start
                return self.data[rel:rel + length]
        raise OSError("synthetic unmapped read")


def _fake_plugin(monkeypatch, mapped, vads, config=None, data=b""):
    layer = FakeLayer(mapped, data)
    context = SimpleNamespace(
        layers={"proc": layer},
        modules={"kernel": SimpleNamespace(symbol_table_name="nt")},
    )
    proc = SimpleNamespace(add_process_layer=lambda: "proc", get_vad_root=lambda: FakeVadRoot(vads))
    monkeypatch.setattr(controlplane.vadinfo.VadInfo, "protect_values",
                        classmethod(lambda cls, context, layer_name, symbol_table: [0] * 32))
    plugin = SimpleNamespace(context=context, config={"kernel": "kernel", **(config or {})}, config_path="path")
    return plugin, proc, layer


def test_only_mapped_ranges_are_scanned_and_unmapped_bytes_are_reported(monkeypatch):
    message = b'{"id":1,"method":"Page.navigate","params":{}}'
    blob = b"." * 64 + message + b"." * 64
    vads = [FakeVad(0x1000, 0x100)]
    plugin, proc, layer = _fake_plugin(monkeypatch, [(0x1000, len(blob))], vads, data=blob)
    hits, stats = controlplane.ControlPlane._scan_process(plugin, proc, 10, "chrome.exe")
    assert len(hits) == 1 and hits[0].action.message_id == 1
    assert stats["bytes_unmapped"] == 0x100 - len(blob)
    assert stats["bytes_scanned"] == len(blob)


def test_huge_reserved_vad_reads_nothing_and_counts_everything_unreadable(monkeypatch):
    vads = [FakeVad(0x200000, 2 * 1024 * 1024 * 1024)]  # reserved, never committed
    plugin, proc, layer = _fake_plugin(monkeypatch, [], vads)
    hits, stats = controlplane.ControlPlane._scan_process(plugin, proc, 10, "chrome.exe")
    assert hits == []
    assert layer.reads == []
    assert stats["bytes_unmapped"] == 2 * 1024 * 1024 * 1024
    assert stats["bytes_scanned"] == 0


def test_hits_carry_their_vad_region_and_provenance_lowers_confidence(monkeypatch):
    region = Region(0x1000, 0x100, False, r"C:\cache\evil.html", "PAGE_READWRITE")
    action = Action("cdp", "event", "Page.frameNavigated", Kind.NAVIGATE, confidence=1.0)
    hit = Hit(0x1010, action, region)
    controlplane.ControlPlane._annotate_hit(hit)
    assert "file_backed_evidence" in action.flags
    assert action.confidence < 1.0

    rwx = Region(0x2000, 0x100, True, "", "PAGE_EXECUTE_READWRITE")
    action2 = Action("cdp", "command", "Runtime.evaluate", Kind.EVALUATE)
    controlplane.ControlPlane._annotate_hit(Hit(0x2010, action2, rwx))
    assert "rwx_region" in action2.flags and action2.risk.value == "medium"
    # Inside a browser the same protection is ordinary V8 JIT, not a finding.
    browser_action = Action("cdp", "command", "Runtime.evaluate", Kind.EVALUATE)
    controlplane.ControlPlane._annotate_hit(Hit(0x2010, browser_action, rwx), jit_expected=True)
    assert "rwx_region_browser_jit" in browser_action.flags
    assert browser_action.risk.value == "info" and "rwx_region" not in browser_action.flags


def test_private_anonymous_region_is_not_labelled_file_backed():
    region = Region(0x1000, 0x100, True, "N/A", "PAGE_READWRITE")
    action = Action("cdp", "event", "Page.loadEventFired", Kind.OTHER, confidence=1.0)
    controlplane.ControlPlane._annotate_hit(Hit(0x1010, action, region))
    assert "file_backed_evidence" not in action.flags
    assert action.confidence == 1.0


def test_private_region_with_non_file_path_is_not_labelled_file_backed():
    region = Region(0x1000, 0x100, True, "[anon]", "PAGE_READWRITE")
    action = Action("cdp", "event", "Page.loadEventFired", Kind.OTHER, confidence=1.0)
    controlplane.ControlPlane._annotate_hit(Hit(0x1010, action, region))
    assert "file_backed_evidence" not in action.flags
    assert action.confidence == 1.0


def test_child_signals_select_an_unlabelled_runtime_as_controller():
    signals = derive_child_signals([("chrome.exe", r"C:\ms-playwright\chrome-win\headless_shell.exe --remote-debugging-pipe")])
    assert "child_browser_debug_transport" in signals
    from glasshouse.parsers.attribution import classify_process
    result = classify_process("python.exe", "python.exe run_agent.py", "auto", child_signals=signals)
    assert result.role == "controller" and result.selected
    assert "child_browser_debug_transport" in result.evidence


def test_child_signals_select_shells_that_launch_browsers_in_auto_scope():
    signals = derive_child_signals([("chrome.exe", "chrome.exe"), ("msedge.exe", "msedge.exe")])
    assert signals == ["child_is_browser"]
    from glasshouse.parsers.attribution import classify_process
    result = classify_process("explorer.exe", "explorer.exe", "auto", child_signals=signals)
    assert result.selected
    assert result.role == "uncertain"


def test_image_from_command_recovers_argv0_and_basenames():
    assert image_from_command(r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\msedgewebview2.exe --type=renderer") == "msedgewebview2.exe"
    assert image_from_command('"C:\\tools\\my agent\\agent.exe" --run') == "agent.exe"
    assert image_from_command("python.exe run_agent.py") == "python.exe"
    assert image_from_command("") == ""


def test_commit_charge_and_missing_charge_are_reported_separately(monkeypatch):
    from volatility3.plugins.glasshouse.parsers.scan import coverage_record
    vad = FakeVad(0x1000, 0x10000)
    vad.get_commit_charge = lambda: 2
    plugin, proc, layer = _fake_plugin(monkeypatch, [], [vad])
    _hits, stats = controlplane.ControlPlane._scan_process(plugin, proc, 10, 'chrome.exe')
    assert stats['vad_commit_charge_bytes'] == 8192
    assert stats['vad_commit_unknown_vads'] == 0
    # At least size-charge of the VAD is uncommitted: that part of the gap is
    # certainly reserve; only the charge-sized remainder stays unclassified.
    assert stats['bytes_reserved_uncommitted'] == 0x10000 - 8192
    cov = coverage_record([stats])
    assert cov['unreadable_bytes'] == 0
    assert 'mapping_gap_unknown' not in cov['by_reason']
    assert 'mapping gaps' not in cov['detail']
    # A VAD without a usable commit charge is counted, never assumed zero.
    plugin, proc, _layer = _fake_plugin(monkeypatch, [], [FakeVad(0x1000, 0x10000)])
    _, stats = controlplane.ControlPlane._scan_process(plugin, proc, 10, 'chrome.exe')
    assert stats['vad_commit_unknown_vads'] == 1
    assert stats['bytes_unmapped'] == 0x10000
    assert stats['bytes_reserved_uncommitted'] == 0


def test_zero_commit_charge_gaps_are_reserved_not_unreadable(monkeypatch):
    from volatility3.plugins.glasshouse.parsers.scan import coverage_record
    vad = FakeVad(0x200000, 2 * 1024 * 1024 * 1024)  # reserved, never committed
    vad.get_commit_charge = lambda: 0
    plugin, proc, layer = _fake_plugin(monkeypatch, [], [vad])
    hits, stats = controlplane.ControlPlane._scan_process(plugin, proc, 10, 'chrome.exe')
    assert hits == [] and layer.reads == []
    assert stats['bytes_unmapped'] == 0
    assert stats['bytes_reserved_uncommitted'] == 2 * 1024 * 1024 * 1024
    cov = coverage_record([stats])
    assert cov['unreadable_bytes'] == 0
    assert 'reserved_uncommitted_bytes' not in cov
    assert cov['by_reason'].get('mapping_gap_unknown', 0) == 0
    assert 'reserved but never committed' not in cov['detail']


def test_clear_mem_commit_flag_marks_gap_reserved_even_without_charge(monkeypatch):
    from volatility3.plugins.glasshouse.parsers.scan import coverage_record
    vad = FakeVad(0x200000, 2 * 1024 * 1024 * 1024)  # reserved, commit charge unreadable
    vad.u = SimpleNamespace(VadFlags=SimpleNamespace(MemCommit=0))
    plugin, proc, layer = _fake_plugin(monkeypatch, [], [vad])
    hits, stats = controlplane.ControlPlane._scan_process(plugin, proc, 10, 'chrome.exe')
    assert hits == [] and layer.reads == []
    assert stats['bytes_unmapped'] == 0
    assert stats['bytes_reserved_uncommitted'] == 2 * 1024 * 1024 * 1024
    cov = coverage_record([stats])
    assert 'reserved_uncommitted_bytes' not in cov
    assert cov['by_reason'].get('mapping_gap_unknown', 0) == 0


def test_pid_generation_collision_and_parent_lifetimes_are_conservative():
    live = SimpleNamespace(UniqueProcessId=42)
    stale = SimpleNamespace(UniqueProcessId=42)
    ghost1 = SimpleNamespace(UniqueProcessId=99)
    ghost2 = SimpleNamespace(UniqueProcessId=99)
    selected = controlplane._unique_process_generations([(stale, False), (live, True), (ghost1, False), (ghost2, False)])
    assert len(selected) == 1 and selected[0][0] is live
    assert controlplane._valid_parent_lifetime(100, 200, 250)
    assert not controlplane._valid_parent_lifetime(300, 200, None)
    assert not controlplane._valid_parent_lifetime(100, 200, 150)
    assert not controlplane._valid_parent_lifetime(None, 200, None)


def test_anchor_spray_in_process_memory_still_recovers_cdp(monkeypatch, caplog):
    # Real _scan_process path: a page-shaped spray must not stop the region
    # before the genuine record, and the cut-off must be logged.
    spray = b' '.join(b'"apiName":"page_' + str(i).encode() + b'"' for i in range(1030))
    message = b'{"id":1,"method":"Page.navigate","params":{"url":"https://example.com"}}'
    data = spray + b' ' + message
    plugin, proc, _layer = _fake_plugin(
        monkeypatch, [(0x1000, len(data))], [FakeVad(0x1000, len(data))], data=data)
    with caplog.at_level("WARNING"):
        hits, stats = controlplane.ControlPlane._scan_process(plugin, proc, 10, 'chrome.exe')
    assert [hit.action.method for hit in hits] == ['Page.navigate']
    assert stats['anchors_dropped_by_parser']['playwright'] > 0
    assert stats['truncated_regions'] == 1
    assert any('anchor budget' in record.message for record in caplog.records)


def test_pool_scan_ghost_with_reused_page_table_is_not_scanned(monkeypatch):
    data = b'{"id":1,"method":"Page.navigate","params":{}}'
    plugin, proc, _layer = _fake_plugin(monkeypatch, [(0x1000, len(data))], [FakeVad(0x1000, len(data))], data=data)
    plugin._proc_origins = {10: "psscan"}
    monkeypatch.setattr(controlplane, "_USER_SPACE_LIMIT", 0x100)  # synthetic: VADs look "kernel"
    hits, stats = controlplane.ControlPlane._scan_process(plugin, proc, 10, "ghost.exe")
    assert hits == [] and stats == {}


def test_jit_expected_covers_browsers_and_runtimes_but_not_cpython():
    from volatility3.plugins.glasshouse import controlplane as cp
    assert cp._jit_expected("browser", "chrome.exe")
    assert cp._jit_expected("controller", "node.exe")
    assert cp._jit_expected("controller", "powershell.exe")
    assert not cp._jit_expected("controller", "python.exe")


def test_user_space_limit_follows_the_layer_architecture():
    from volatility3.plugins.glasshouse import controlplane as cp

    class Layer:
        def __init__(self, arch): self.metadata = {"architecture": arch}

    class Context:
        def __init__(self, arch): self.layers = {"proc": Layer(arch)}

    assert cp._user_space_limit(Context("Intel32"), "proc") == 0x80000000
    assert cp._user_space_limit(Context("Intel64"), "proc") == 0x800000000000


def test_renderer_demotion_and_file_backed_discount_both_apply():
    from volatility3.plugins.glasshouse import controlplane as cp
    region = Region(0x1000, 0x100, False, r"C:\cache\page.html", "PAGE_READWRITE")
    action = Action("cdp", "command", "Runtime.evaluate", Kind.EVALUATE, confidence=1.0)
    cp._demote_renderer_content(action)
    cp.ControlPlane._annotate_hit(Hit(0x1010, action, region))
    assert "renderer_content_may_be_untrusted" in action.flags
    assert "file_backed_evidence" in action.flags
    assert action.confidence == 0.18   # capped at 0.3, then file-backed ×0.6
