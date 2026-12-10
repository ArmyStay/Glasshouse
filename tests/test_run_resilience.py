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
        parent_delta_s=1.3)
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
