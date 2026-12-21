"""Acceptance tests for the review's validation-only task set (Dec 2026).

TASK 1: one malformed object must not end a ten-minute scan — a bare-string
action and an empty refs list go in, records come out.
TASK 3: an expired handle-walk budget skips remaining walks and flags the
rows rather than failing.
"""
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "plugins"))
import volatility3.plugins
volatility3.plugins.__path__.append(str(ROOT / "plugins"))
from volatility3.plugins.glasshouse import controlplane
from glasshouse.parsers.model import Action, Kind, Risk
from glasshouse.parsers.scan import Hit


class FakePlugin(controlplane.ControlPlane):
    # Shadow the framework's read-only properties so the test can install a
    # plain config/context without a full PluginInterface constructor.
    config = None
    context = None


def _plugin(config=None):
    plugin = FakePlugin.__new__(FakePlugin)
    plugin.config = config or {}
    plugin.context = SimpleNamespace()
    plugin._progress_callback = None
    return plugin


def test_run_yields_records_despite_bare_string_action_and_empty_refs(monkeypatch, tmp_path, caplog):
    """TASK 1 acceptance: hostile Action shape + empty refs, run still yields."""
    jsonl_path = tmp_path / "out.jsonl"
    plugin = _plugin({"skip-net": True, "stats": True, "jsonl": str(jsonl_path),
                      "rule-span-mb": "bogus", "handle-walk-timeout": "not-a-number"})

    good_action = Action("cdp", "command", "Page.navigate", Kind.NAVIGATE,
                         target="https://portal.example/login", risk=Risk.LOW)
    good_hit = Hit(0x20, good_action)
    broken_hit = Hit(0x10, "a bare string")  # the action object is a bare string
    near_miss_action = Action("cdp", "command", "Storage.getCookies", Kind.READ_COOKIES, risk=Risk.HIGH)
    near_miss_hit = Hit(0x30, near_miss_action,
                        region=SimpleNamespace(path="page.html", protection=object(),
                                               start=0, size=16, private=True))

    monkeypatch.setattr(controlplane.ControlPlane, "_candidates",
                        lambda self: iter([(SimpleNamespace(), 1, "python.exe", "", "controller", [])]))
    monkeypatch.setattr(controlplane.ControlPlane, "_scan_process",
                        lambda self, proc, pid, name: ([broken_hit, good_hit, near_miss_hit], {}))
    # An empty-refs transport match used to raise IndexError and kill the run.
    plugin._transport_matches = [SimpleNamespace(kind="shared_pipe_name", detail="d",
                                                 refs=[], flags=["shared_pipe_name"], confidence=0.6)]
    plugin._transport_names = {}
    plugin._incomplete_walks = set()
    plugin._handle_walk_budget_expired = False

    captured = {}

    class StubGrid:
        def __init__(self, columns, generator):
            captured["generator"] = generator

    monkeypatch.setattr(controlplane.renderers, "TreeGrid", StubGrid)
    import logging
    with caplog.at_level(logging.DEBUG):
        plugin.run()  # must not raise
        rows = list(captured["generator"])  # generate() runs lazily on consumption
    logged = " | ".join(record.getMessage() for record in caplog.records)
    assert "rule-span-mb" in logged          # the option error names the option
    assert "handle-walk-timeout" in logged
    methods = [row[1][7] for row in rows]
    assert "Page.navigate" in methods            # the run still yields records
    assert "Storage.getCookies" in methods       # the kept near-miss survives too

    written = [json.loads(line) for line in jsonl_path.read_text().splitlines()]
    flags_by_method = {r.get("method"): r.get("flags") for r in written}
    assert "annotate_error" in flags_by_method["Storage.getCookies"]  # kept AND flagged
    assert all(r.get("corroboration") == [] for r in written)         # TASK 5 schema


def test_expired_handle_walk_budget_skips_and_flags_rows(monkeypatch):
    """TASK 3 acceptance: expired budget skips walks and flags rows, no failure."""
    plugin = _plugin({"kernel": "nt"})
    plugin._handle_walk_timeout = 20.0
    calls = []

    def fake_read(self, proc, pid, time_budget=controlplane.HANDLE_WALK_SECONDS):
        calls.append(pid)
        return [controlplane.HandleRef(pid, 0x10 + pid, 0x1000, "File",
                                       r"\Device\NamedPipe\chrome.debug.0")]

    monkeypatch.setattr(controlplane.ControlPlane, "_read_handles", fake_read)
    rows = [(SimpleNamespace(), 1, "python.exe", "--remote-debugging-pipe", None),
            (SimpleNamespace(), 2, "chrome.exe", "chrome.exe --remote-debugging-pipe", 1),
            (SimpleNamespace(), 3, "node.exe", "", 2)]
    ticks = iter([0.0, 0.5, 1.5, 2.5])
    monkeypatch.setattr(controlplane, "time", SimpleNamespace(monotonic=lambda: next(ticks)))

    matches, signals = controlplane.ControlPlane._resolve_transports(plugin, rows, deadline=1.0)
    assert calls == [1, 2]                       # pid 3's walk was skipped, not attempted
    assert plugin._incomplete_walks == {3}
    assert plugin._handle_walk_budget_expired

    transport_rows = controlplane.handle_transport_rows(
        matches, {1: "python.exe", 2: "chrome.exe"},
        incomplete_pids=plugin._incomplete_walks,
        walk_partial=plugin._handle_walk_budget_expired)
    assert transport_rows, "walks before expiry must still produce rows"
    assert "handle_walk_partial" in transport_rows[0]["flags"]  # flagged, not failed


def test_handle_transport_rows_count_errors_and_skip_empty_refs():
    errors = []
    empty = SimpleNamespace(kind="shared_pipe_name", detail="d", refs=[],
                            flags=["shared_pipe_name"], confidence=0.6)
    broken = object()
    rows = controlplane.handle_transport_rows([empty, broken], {}, errors=errors)
    assert rows == []
    assert len(errors) == 2  # transport_row_errors counter fed


def test_transport_walk_rows_include_uncertain_with_evidence():
    proc = object()
    rows = [
        (proc, 5, "mystery.exe", "mystery.exe --remote-debugging-port=9333", None),  # uncertain w/ evidence
        (proc, 6, "svchost.exe", "", None),                  # uncertain, no_role_evidence
        (proc, 4, "helper.exe", "helper.exe --foo", None),   # uncertain, no_role_evidence
    ]
    by_pid = {row[1]: row for row in rows}
    picked = {row[1] for row in
              controlplane.ControlPlane._transport_walk_rows(rows, by_pid, {}, "auto")}
    assert picked == {5}  # marked uncertain with real evidence; the evidence-free
    # hundreds-of-walks cases (svchost, plain helper) stay out of the walk set


def test_canary_outputs_do_not_leak_the_file_path(monkeypatch, tmp_path, caplog):
    """The canary file path reveals the test setup and must not reach output."""
    canary_file = tmp_path / "secret-canary.txt"
    canary_file.write_text("PROTECTEDCANARYPROBE42")
    jsonl_path = tmp_path / "canary-out.jsonl"
    plugin = _plugin({"skip-net": True, "jsonl": str(jsonl_path),
                      "canary-file": str(canary_file)})
    monkeypatch.setattr(controlplane.ControlPlane, "_candidates", lambda self: iter([]))
    monkeypatch.setattr(controlplane.ControlPlane, "_scan_process",
                        lambda self, proc, pid, name: ([], {}))
    plugin._transport_matches = []
    plugin._transport_names = {}
    plugin._incomplete_walks = set()
    plugin._handle_walk_budget_expired = False
    captured = {}

    class StubGrid:
        def __init__(self, columns, generator):
            captured["generator"] = generator

    monkeypatch.setattr(controlplane.renderers, "TreeGrid", StubGrid)
    import logging
    with caplog.at_level(logging.DEBUG):
        plugin.run()
        list(captured["generator"])
    text = jsonl_path.read_text()
    assert "canary-verification" in text and "salt_hex" in text   # digests + salt ARE published
    assert str(canary_file) not in text                            # the path is not
    assert str(canary_file) not in "".join(r.getMessage() for r in caplog.records)


def test_script_mapping_detail_composes_the_launch_chain():
    from glasshouse.controlplane import script_mapping_detail
    detail = script_mapping_detail(
        r"C:\Users\lab\driver.js", 0x7FF6A0000,
        token={"session": 1, "integrity": "Medium", "sid": "S-1-5-21-1-2-3-1001"},
        created="2026-02-10T12:00:00+00:00", parent_pid=678, parent_name="explorer.exe",
        parent_delta_s=1.3, role="controller")
    assert detail == ("driver script: C:\\Users\\lab\\driver.js (mapped from disk, VAD 0x7ff6a0000); "
                      "launch chain: process created 2026-02-10T12:00:00+00:00, "
                      "parent PID 678 explorer.exe, +1.3 s after the parent; "
                      "token: session 1, integrity Medium, sid S-1-5-21-1-2-3-1001")


def test_token_context_is_defensive_on_broken_structures():
    from glasshouse.controlplane import _token_context

    class Broken:
        def __getattr__(self, name):
            raise RuntimeError("unreadable object")

    assert _token_context(Broken()) == {}




def test_candidates_passes_kernel_symbol_table_to_cmdline(monkeypatch):
    plugin = _plugin({'kernel': 'kernel-module', 'scope': 'all', 'dead-processes': False})
    plugin.context.modules = {'kernel-module': SimpleNamespace(symbol_table_name='kernel-symbols')}
    proc = SimpleNamespace(UniqueProcessId=42, InheritedFromUniqueProcessId=0,
                           ImageFileName=b'node.exe', vol=SimpleNamespace(offset=0x123))
    monkeypatch.setattr(controlplane.pslist.PsList, 'list_processes', lambda **kw: [proc])
    monkeypatch.setattr(controlplane.pslist.PsList, 'create_pid_filter', lambda *a: lambda p: False)
    monkeypatch.setattr(controlplane.utility, 'array_to_string', lambda value: 'node.exe')
    seen = []
    def get_cmdline(context, table, process):
        seen.append((table, process))
        return 'node.exe driver.js'
    monkeypatch.setattr(controlplane.cmdline.CmdLine, 'get_cmdline', get_cmdline)
    monkeypatch.setattr(controlplane.ControlPlane, '_resolve_transports', lambda self, rows: ([], {}))
    assert list(plugin._candidates())
    assert seen == [('kernel-symbols', proc)]


def test_process_layer_failure_reports_source_and_parent_type(caplog):
    import logging
    plugin = _plugin()
    plugin.context.layers = {'raw': b'raw memory'}
    plugin._proc_origins = {42: 'psscan'}
    def broken(): raise TypeError('not a translation layer')
    proc = SimpleNamespace(vol=SimpleNamespace(layer_name='raw'), add_process_layer=broken)
    with caplog.at_level(logging.WARNING):
        assert plugin._scan_process(proc, 42, 'node.exe') == ([], {})
    assert 'source=psscan parent_layer=raw parent_type=bytes' in caplog.text


def test_no_candidates_writes_diagnostic_and_warns_once(monkeypatch, tmp_path, caplog):
    import logging
    plugin = _plugin({'skip-net': True, 'jsonl': str(tmp_path / 'empty.jsonl')})
    def candidates(self):
        self._candidate_total = 1
        self._cmdline_unavailable = 1
        self._candidate_diagnostics = [{'pid': 55, 'name': 'other.exe', 'role': 'uncertain', 'evidence': ['no_role_evidence'], 'selected': False}]
        return iter([])
    monkeypatch.setattr(controlplane.ControlPlane, '_candidates', candidates)
    captured = {}
    class Grid:
        def __init__(self, columns, generator): captured['generator'] = generator
    monkeypatch.setattr(controlplane.renderers, 'TreeGrid', Grid)
    with caplog.at_level(logging.WARNING):
        plugin.run(); list(captured['generator'])
    records = [json.loads(x) for x in (tmp_path / 'empty.jsonl').read_text().splitlines()]
    assert len(records) == 1 and records[0]['action'] == 'no_candidates'
    assert records[0]['source'] == 'candidate-selection' and records[0]['cmdline_unavailable'] == 1
    assert records[0]['rejected_reasons'] == {'no_role_evidence': 1}
    assert records[0]['processes'][0]['pid'] == 55
    assert len([r for r in caplog.records if 'no candidates:' in r.message]) == 1
    assert 'time_source' in records[0]


def test_process_listing_emits_rows_without_scan_or_cmdline(monkeypatch, tmp_path):
    plugin = _plugin({'kernel': 'module', 'scope': 'auto', 'dead-processes': False,
                      'list-processes': True, 'skip-net': True, 'jsonl': str(tmp_path / 'p.jsonl')})
    plugin.context.modules = {'module': SimpleNamespace(symbol_table_name='symbols')}
    proc = SimpleNamespace(UniqueProcessId=42, InheritedFromUniqueProcessId=0,
                           ImageFileName=b'iexplore.exe', vol=SimpleNamespace(offset=123))
    monkeypatch.setattr(controlplane.pslist.PsList, 'list_processes', lambda **kw: [proc])
    monkeypatch.setattr(controlplane.pslist.PsList, 'create_pid_filter', lambda *a: lambda p: False)
    monkeypatch.setattr(controlplane.utility, 'array_to_string', lambda value: 'iexplore.exe')
    def forbidden(*args, **kwargs): raise AssertionError('process layer/scan must not run')
    monkeypatch.setattr(controlplane.cmdline.CmdLine, 'get_cmdline', forbidden)
    monkeypatch.setattr(controlplane.ControlPlane, '_scan_process', forbidden)
    monkeypatch.setattr(controlplane.psscan.PsScan, 'scan_processes', forbidden)
    monkeypatch.setattr(controlplane.ControlPlane, '_resolve_transports', forbidden)
    captured = {}
    class Grid:
        def __init__(self, columns, generator): captured['generator'] = generator
    monkeypatch.setattr(controlplane.renderers, 'TreeGrid', Grid)
    plugin.run(); list(captured['generator'])
    rows = [json.loads(x) for x in (tmp_path / 'p.jsonl').read_text().splitlines()]
    assert len(rows) == 1 and rows[0]['pid'] == 42 and rows[0]['selected']
    assert 'browser_unparsed:iexplore' in rows[0]['role_evidence']
    assert 'cmdline_not_attempted_listing_only' in rows[0]['role_evidence']


def test_cmdline_failures_and_pid_filter_polarity(monkeypatch):
    plugin = _plugin({'kernel': 'module', 'scope': 'all', 'dead-processes': False, 'pid': [9]})
    plugin.context.modules = {'module': SimpleNamespace(symbol_table_name='symbols')}
    procs = [SimpleNamespace(UniqueProcessId=n, InheritedFromUniqueProcessId=0,
                ImageFileName=b'x', vol=SimpleNamespace(offset=n)) for n in (8, 9, 10)]
    monkeypatch.setattr(controlplane.pslist.PsList, 'list_processes', lambda **kw: procs)
    monkeypatch.setattr(controlplane.utility, 'array_to_string', lambda value: 'iexplore.exe')
    def fail(context, table, proc): raise RuntimeError('unreadable')
    monkeypatch.setattr(controlplane.cmdline.CmdLine, 'get_cmdline', fail)
    monkeypatch.setattr(controlplane.ControlPlane, '_resolve_transports', lambda self, rows: ([], {}))
    rows = list(plugin._candidates())
    assert [r[1] for r in rows] == [9]
    assert plugin._cmdline_unavailable == 3
    assert sum(d['selected'] for d in plugin._candidate_diagnostics) == 1


def test_cmdline_failures_report_every_attempt_not_just_last_error(monkeypatch, caplog):
    import logging
    plugin = _plugin({'kernel': 'module', 'scope': 'all', 'dead-processes': False})
    plugin.context.modules = {'module': SimpleNamespace(symbol_table_name='symbols')}
    proc = SimpleNamespace(UniqueProcessId=42, InheritedFromUniqueProcessId=0,
                           ImageFileName=b'chrome.exe', vol=SimpleNamespace(offset=7))
    monkeypatch.setattr(controlplane.pslist.PsList, 'list_processes', lambda **kw: [proc])
    monkeypatch.setattr(controlplane.utility, 'array_to_string', lambda value: 'chrome.exe')
    def fail(context, table, proc):
        if table == 'symbols':
            raise RuntimeError('primary failure')
        raise controlplane.exceptions.SymbolError('_PEB', 'module')
    monkeypatch.setattr(controlplane.cmdline.CmdLine, 'get_cmdline', fail)
    monkeypatch.setattr(controlplane.ControlPlane, '_resolve_transports', lambda self, rows: ([], {}))
    with caplog.at_level(logging.WARNING):
        list(plugin._candidates())
    entry = plugin._candidate_diagnostics[0]
    assert entry['cmdline_error'] == 'symbols:RuntimeError; module:SymbolError'
    assert 'symbols:RuntimeError' in caplog.text
    # The fallback SymbolError must not mask the primary failure.
    assert caplog.text.index('symbols:RuntimeError') < caplog.text.index('module:SymbolError')


def test_script_mapping_only_labels_controllers_as_drivers():
    assert controlplane.script_mapping_detail('a.js', 0).startswith('mapped script file:')
    assert controlplane.script_mapping_detail('a.js', 0, role='controller').startswith('driver script:')


def test_cve_context_emits_version_context_and_snapshot_hash(monkeypatch, tmp_path):
    plugin = _plugin({'skip-net': True, 'cve-context': True, 'image-capture-time': '2026-11-10T00:00:00Z', 'jsonl': str(tmp_path / 'cve.jsonl')})
    proc = SimpleNamespace()
    monkeypatch.setattr(controlplane.ControlPlane, '_candidates', lambda self: iter([(proc, 40, 'chrome.exe', 'chrome.exe', 'browser', [])]))
    monkeypatch.setattr(controlplane.ControlPlane, '_scan_process', lambda *args: ([], {}))
    monkeypatch.setattr(controlplane, '_read_process_pe_version', lambda *args: (157, 0, 8103, 49))
    plugin.config_path = 'test'
    plugin._transport_matches, plugin._transport_names = [], {}
    captured = {}
    class Grid:
        def __init__(self, columns, generator): captured['generator'] = generator
    monkeypatch.setattr(controlplane.renderers, 'TreeGrid', Grid)
    plugin.run(); list(captured['generator'])
    rows = [json.loads(x) for x in (tmp_path / 'cve.jsonl').read_text().splitlines()]
    record = next(r for r in rows if r['action'] == 'advisory_context')
    assert record['time_source'] is None
    assert 'datetime' not in record
    assert record['cve_context']['comparisons'][0]['version_predates_release_with_fix']
    assert 'context_only_not_exploitation' in record['flags']


def test_captured_pslist_selects_browser_and_parent_in_scan_and_listing(monkeypatch):
    """Exercise the real adapter selection with recorded Windows PIDs/times."""
    from datetime import datetime
    capture = (ROOT / 'reports' / 'exp 1' / 'pslist.txt').read_text(encoding='utf-16')
    procs = []
    for line in capture.splitlines():
        fields = line.split('\t')
        if len(fields) < 10 or not fields[0].isdigit() or not fields[1].isdigit():
            continue
        try:
            created = datetime.fromisoformat(fields[8].replace(' UTC', '+00:00'))
        except ValueError:
            continue
        procs.append(SimpleNamespace(UniqueProcessId=int(fields[0]),
            InheritedFromUniqueProcessId=int(fields[1]), ImageFileName=fields[2].encode(),
            vol=SimpleNamespace(offset=int(fields[3], 16)),
            get_create_time=lambda created=created: created))
    monkeypatch.setattr(controlplane.pslist.PsList, 'list_processes', lambda **kw: procs)
    monkeypatch.setattr(controlplane.pslist.PsList, 'create_pid_filter', lambda *a: lambda p: False)
    monkeypatch.setattr(controlplane.utility, 'array_to_string', lambda value: value.decode())
    monkeypatch.setattr(controlplane.cmdline.CmdLine, 'get_cmdline', lambda *a: '')
    monkeypatch.setattr(controlplane.ControlPlane, '_resolve_transports', lambda self, rows: ([], {}))
    for listing in (False, True):
        plugin = _plugin({'kernel': 'module', 'scope': 'auto', 'dead-processes': False,
                          'list-processes': listing})
        plugin.context.modules = {'module': SimpleNamespace(symbol_table_name='symbols')}
        selected = {row[1] for row in plugin._candidates()}
        assert {3960, 10020} <= selected
        parent = next(item for item in plugin._candidate_diagnostics if item['pid'] == 3960)
        assert parent['selected'] and 'child_is_browser' in parent['evidence']


def test_xp_netscan_not_implemented_is_skipped_and_logged(monkeypatch, caplog):
    import logging
    plugin = _plugin({'kernel': 'module'})
    plugin.config_path = 'test'
    def unsupported(*args):
        raise NotImplementedError('XP')
    monkeypatch.setattr(controlplane.netscan.NetScan, 'create_netscan_symbol_table', unsupported)
    with caplog.at_level(logging.WARNING):
        assert plugin._network_actions({}, {}) == []
    assert 'SKIPPED (NotImplementedError)' in caplog.text
