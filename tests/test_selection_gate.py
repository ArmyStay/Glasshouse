"""Default-scope selection gate against the real run's process set.

Fixtures are loaded from the raw captures in ``reports/exp 1/`` (pslist.txt,
pstree.txt, cmdline.txt).  Every PID, parent link and image name is real;
nothing is invented.  pslist and pstree must agree on the process set.

The regression test in this file is the step-1 reproduction: the real process
set must yield a non-empty default-scope selection containing a browser and
its parent.  On the pre-fix gate this failed - explorer.exe (PID 3960, parent
of chrome.exe PID 10020 and msedge.exe PID 9464) was rejected because its
only evidence was ``child_is_browser`` + ``no_role_evidence`` and the default
scope had no parent-of-browser rule.
"""
import re
import sys
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "plugins"))
import volatility3.plugins
volatility3.plugins.__path__.append(str(ROOT / "plugins"))
from volatility3.framework import renderers
from volatility3.plugins.glasshouse import controlplane

REPORTS = ROOT / "reports" / "exp 1"


def _read_console_text(name):
    data = (REPORTS / name).read_bytes()
    return data.decode("utf-16", errors="replace").replace("\r\n", "\n")


def load_process_rows():
    """Real (pid, ppid, name, command, created, exited) rows; pslist + pstree must agree."""
    pslist_rows = {}
    for line in _read_console_text("pslist.txt").split("\n"):
        match = re.match(r"^(\d+)\t(\d+)\t([^\t]+)\t(\S+)\t(\d+)\t(\S+)\t(\S+)\t(\S+)\t([^\t]+)\t([^\t]+)", line)
        if match:
            pslist_rows[int(match.group(1))] = (int(match.group(2)), match.group(3),
                                                match.group(9).strip(), match.group(10).strip())
    pstree_rows = {}
    for line in _read_console_text("pstree.txt").split("\n"):
        match = re.match(r"^(?:\*+\s+)?(\d+)\t(\d+)\t([^\t]+)\t", line)
        if match:
            pstree_rows[int(match.group(1))] = (int(match.group(2)), match.group(3))
    assert pslist_rows, "pslist.txt fixture produced no rows"
    assert set(pslist_rows) == set(pstree_rows), "pslist/pstree disagree on the process set"
    for pid in pslist_rows:
        assert pslist_rows[pid][:2] == pstree_rows[pid], "pslist/pstree disagree for PID %d" % pid
    commands = {}
    for line in _read_console_text("cmdline.txt").split("\n"):
        parts = line.split("\t")
        if parts[0].isdigit() and len(parts) >= 3:
            commands[int(parts[0])] = "\t".join(parts[2:])
    return [(pid, ppid, name, commands.get(pid, ""), created, exited)
            for pid, (ppid, name, created, exited) in sorted(pslist_rows.items())]


class FakeProc(SimpleNamespace):
    def get_create_time(self):
        return self._created

    def get_exit_time(self):
        return self._exited


class FakePlugin(controlplane.ControlPlane):
    config = None
    context = None
    config_path = "path"


def _plugin(config=None):
    plugin = FakePlugin.__new__(FakePlugin)
    plugin.config = config or {}
    plugin.context = SimpleNamespace()
    plugin._progress_callback = None
    return plugin


def install_fixture(monkeypatch, rows=None):
    """Wire the real process rows into the plugin's enumeration seams.

    ``rows`` items are (pid, ppid, name, command) or (pid, ppid, name,
    command, created, exited) as produced by ``load_process_rows``.
    """
    rows = rows if rows is not None else load_process_rows()
    procs = []
    for index, row in enumerate(rows):
        pid, ppid, name, _command = row[:4]
        created, exited = (row[4], row[5]) if len(row) > 5 else (None, None)
        created_dt = None
        if created and created != "N/A":
            created_dt = datetime.fromisoformat(created.replace(" UTC", "+00:00"))
        # The real EPROCESS accessor returns an absent-value object, not None,
        # for an unset exit time; keep that shape so the guards see it.
        exited_dt = exited if exited and exited != "N/A" else renderers.NotApplicableValue()
        procs.append(FakeProc(UniqueProcessId=pid, InheritedFromUniqueProcessId=ppid,
                              ImageFileName=name, vol=SimpleNamespace(offset=0x1000 + index),
                              _created=created_dt, _exited=exited_dt))
    monkeypatch.setattr(controlplane.pslist.PsList, "list_processes", lambda **kw: list(procs))
    monkeypatch.setattr(controlplane.pslist.PsList, "create_pid_filter",
                        lambda *a, **kw: (lambda p: False))
    monkeypatch.setattr(controlplane.utility, "array_to_string",
                        lambda value, **kw: value if isinstance(value, str) else bytes(value).decode("latin-1"))
    monkeypatch.setattr(controlplane.cmdline.CmdLine, "get_cmdline",
                        lambda context, table, proc: dict((r[0], r[3]) for r in rows).get(int(proc.UniqueProcessId), ""))
    monkeypatch.setattr(controlplane.ControlPlane, "_resolve_transports", lambda self, rows: ([], {}))
    return procs


def test_default_scope_on_real_process_set_includes_browser_and_parent(monkeypatch):
    """Step-1 regression: real process set -> non-empty default scope with the
    browser and its parent (the parent was the condition silently rejected on
    the pre-fix gate)."""
    install_fixture(monkeypatch)
    plugin = _plugin({"kernel": "nt", "dead-processes": False})
    plugin.context.modules = {"nt": SimpleNamespace(symbol_table_name="nt")}
    selected_rows = list(plugin._candidates())
    selected = {row[1] for row in selected_rows}
    assert selected, "default scope selected nothing from the real process set"
    assert 10020 in selected, "chrome.exe root PID 10020 not selected"
    assert 9464 in selected, "msedge.exe root PID 9464 not selected"
    assert 3960 in selected, "explorer.exe PID 3960 (parent of both browsers) not selected"


# ---- default-scope rules: one test per rule (3a sub-rules, 3b, 3c, 3d) ----

from glasshouse.parsers.attribution import classify_process


def test_default_scope_rule_known_browser_images():
    # Rule 1, highest priority: a known browser image is always in scope.
    browser = classify_process("chrome.exe", "chrome.exe --type=renderer", "auto")
    assert browser.selected and browser.reason == "include: browser_image"
    assert browser.role == "browser"
    # The rule order is the reported reason: a browser with a debug port is
    # still first and foremost a known browser image.
    with_debug = classify_process("chrome.exe", "chrome.exe --remote-debugging-port=9222", "auto")
    assert with_debug.reason == "include: browser_image"


def test_default_scope_rule_debug_transport_command_line():
    # Rule 2: any process with a debug-transport command line is in scope,
    # even when its image name is unknown.
    driver = classify_process("customhost.exe", "customhost.exe --remote-debugging-port=9222", "auto")
    assert driver.selected and driver.reason == "include: debug_transport_command_line"
    assert "debug_port_transport" in driver.evidence
    pipe = classify_process("agent.exe", "agent.exe --remote-debugging-pipe", "auto")
    assert pipe.selected and pipe.reason == "include: debug_transport_command_line"


def test_default_scope_rule_child_of_browser():
    # Rule 3: children of a browser are in scope, whatever their image.
    runtime_child = classify_process("python.exe", "python.exe worker.js", "auto",
                                     parent_name="chrome.exe")
    assert runtime_child.selected and runtime_child.reason == "include: child_of_browser"
    helper_child = classify_process("helper.exe", "", "auto", parent_name="chrome.exe")
    assert helper_child.selected and helper_child.reason == "include: child_of_browser"


def test_default_scope_rule_parent_of_browser():
    # Rule 4: parents of a browser are in scope - the missing rule that left
    # the real run's driver chain (explorer.exe -> chrome.exe) unselected.
    parent = classify_process("explorer.exe", "explorer.exe", "auto",
                              child_signals=["child_is_browser"])
    assert parent.selected and parent.reason == "include: parent_of_browser"


def test_default_scope_rule_loopback_listener_owner(monkeypatch):
    # Rule 5: owners of loopback listeners are in scope when netscan works.
    owner = classify_process("svchost.exe", "", "auto", loopback_listener=True)
    assert owner.selected and owner.reason == "include: loopback_listener_owner"
    # Wiring: _candidates passes the rule from netscan rows; non-loopback
    # listeners do not qualify.
    install_fixture(monkeypatch, rows=[(42, 4, "svchost.exe", ""),
                                       (43, 4, "svchost.exe", "")])
    listener = SimpleNamespace(get_owner_pid=lambda: 42, State=None,
                               dual_stack_sockets=lambda: iter([("v4", "127.0.0.1", "*")]))
    remote = SimpleNamespace(get_owner_pid=lambda: 43, State=None,
                             dual_stack_sockets=lambda: iter([("v4", "10.0.2.15", "*")]))
    monkeypatch.setattr(controlplane, "_fetch_netscan_objects", lambda owner: [listener, remote])
    plugin = _plugin({"kernel": "nt", "dead-processes": False})
    plugin.context.modules = {"nt": SimpleNamespace(symbol_table_name="nt")}
    by_pid = {row[1]: row for row in plugin._candidates()}
    reasons = {item["pid"]: item.get("reason") for item in plugin._candidate_diagnostics}
    assert 42 in by_pid and reasons[42] == "include: loopback_listener_owner"
    assert 43 not in by_pid and reasons[43].startswith("excluded")


def test_browser_present_never_yields_empty_set_and_brings_its_chain(monkeypatch):
    # 3b: a browser image alone is never an empty set, and when a browser is
    # present its parents and children are in scope by default.  Real PIDs
    # from the fixture: explorer.exe 3960 -> chrome.exe 10020 -> 10056.
    rows = [row for row in load_process_rows() if row[0] in (3960, 10020, 10056)]
    install_fixture(monkeypatch, rows=rows)
    plugin = _plugin({"kernel": "nt", "dead-processes": False})
    plugin.context.modules = {"nt": SimpleNamespace(symbol_table_name="nt")}
    selected = {row[1] for row in plugin._candidates()}
    assert selected == {3960, 10020, 10056}
    install_fixture(monkeypatch, rows=[row for row in load_process_rows() if row[0] == 10020])
    plugin = _plugin({"kernel": "nt", "dead-processes": False})
    plugin.context.modules = {"nt": SimpleNamespace(symbol_table_name="nt")}
    assert {row[1] for row in plugin._candidates()} == {10020}


def test_iexplore_is_a_recognised_browser_image_identified_not_parsed():
    # 3c: a legacy browser image is identified so it is never silently empty;
    # its protocol stays unparsed.
    for name in ("iexplore.exe", "iexplore"):
        result = classify_process(name, "", "auto")
        assert result.selected and result.reason == "include: browser_image"
        assert result.role == "browser"
        assert "browser_unparsed:iexplore" in result.evidence


def test_empty_default_scope_warns_with_every_exclusion_reason(monkeypatch, tmp_path, caplog):
    # 3d: an empty selection is loud and self-explaining, never a silent
    # empty file.
    import json
    import logging
    plugin = _plugin({"kernel": "nt", "skip-net": True, "jsonl": str(tmp_path / "out.jsonl")})
    excluded_reason = ("excluded: not a known browser image; no debug-transport command line; "
                       "not a child of a browser; not a parent of a browser; "
                       "not a loopback listener owner; no controller or kernel evidence")

    def candidates(self):
        self._candidate_total = 2
        self._cmdline_unavailable = 2
        self._candidate_diagnostics = [
            {"pid": 55, "name": "other.exe", "role": "uncertain", "evidence": ["no_role_evidence"],
             "selected": False, "reason": excluded_reason},
            {"pid": 56, "name": "svchost.exe", "role": "uncertain", "evidence": ["no_role_evidence"],
             "selected": False, "reason": excluded_reason}]
        return iter([])

    monkeypatch.setattr(controlplane.ControlPlane, "_candidates", candidates)
    captured = {}

    class Grid:
        def __init__(self, columns, generator):
            captured["generator"] = generator

    monkeypatch.setattr(controlplane.renderers, "TreeGrid", Grid)
    with caplog.at_level(logging.WARNING):
        plugin.run()
        list(captured["generator"])
    warnings = " | ".join(r.getMessage() for r in caplog.records)
    assert "no candidates" in warnings
    for phrase in ("not a known browser image", "no debug-transport command line",
                   "not a child of a browser", "not a parent of a browser",
                   "not a loopback listener owner"):
        assert phrase in warnings, "warning does not name exclusion reason: " + phrase
    records = [json.loads(line) for line in (tmp_path / "out.jsonl").read_text().splitlines()]
    assert records[0]["action"] == "no_candidates"
    assert all(entry.get("reason") == excluded_reason for entry in records[0]["processes"])


def test_list_processes_records_per_pid_include_exclude_reasons(monkeypatch):
    # Task 6: --list-processes on the real fixture is self-explaining per PID.
    install_fixture(monkeypatch)
    plugin = _plugin({"kernel": "nt", "dead-processes": False, "list-processes": True})
    plugin.context.modules = {"nt": SimpleNamespace(symbol_table_name="nt")}
    rows = list(plugin._candidates())
    by_pid = {row[1]: row for row in rows}
    reasons = {item["pid"]: item.get("reason") for item in plugin._candidate_diagnostics}
    assert all(reasons.values()), "every PID needs an include/exclude reason"
    assert reasons[10020] == "include: browser_image"          # chrome.exe root
    assert reasons[9464] == "include: browser_image"           # msedge.exe root
    assert reasons[3960] == "include: parent_of_browser"       # explorer.exe
    assert reasons[4472] == "include: parent_of_browser"       # searchhost.exe (webview parent)
    assert 7348 in by_pid or reasons[7348].startswith("excluded")
    assert reasons[7348].startswith("excluded")
    assert 10020 in by_pid and 3960 in by_pid


def test_pid_filter_errors_do_not_abort_selection(monkeypatch):
    # Task 5: the pid filter dereferences the process object itself (vol3's
    # create_pid_filter reads x.UniqueProcessId / x.ImageFileName).  A partial
    # EPROCESS there must not abort the whole selection - this was the one
    # unguarded process-object access on the selection path.
    install_fixture(monkeypatch, rows=[row for row in load_process_rows() if row[0] in (10020, 3960)])
    def broken_filter(*a, **kw):
        def flt(proc):
            raise TypeError("requirements only accept str type: None")
        return flt
    monkeypatch.setattr(controlplane.pslist.PsList, "create_pid_filter", broken_filter)
    plugin = _plugin({"kernel": "nt", "dead-processes": False, "skip-net": True})
    plugin.context.modules = {"nt": SimpleNamespace(symbol_table_name="nt")}
    rows = list(plugin._candidates())
    assert {row[1] for row in rows} == {10020, 3960}
    for item in plugin._candidate_diagnostics:
        assert "pid_filter_error:TypeError" in item["evidence"]


def test_cmdline_true_failure_surfaces_on_fixture_rows(monkeypatch, caplog):
    # Task 7: with two candidate symbol tables the diagnostics must surface
    # the true (first) failure, not the fallback's SymbolError - on the real
    # fixture rows, where a total cmdline failure must not empty the set.
    import logging
    install_fixture(monkeypatch)
    plugin = _plugin({"kernel": "nt", "dead-processes": False, "skip-net": True})
    plugin.context.modules = {"nt": SimpleNamespace(symbol_table_name="nt-symbols")}

    def fail(context, table, proc):
        if table == "nt-symbols":
            raise RuntimeError("primary symbol-table failure")
        raise controlplane.exceptions.SymbolError("_PEB", "nt")

    monkeypatch.setattr(controlplane.cmdline.CmdLine, "get_cmdline", fail)
    with caplog.at_level(logging.WARNING):
        rows = list(plugin._candidates())
    chrome = [item for item in plugin._candidate_diagnostics if item["pid"] == 10020][0]
    assert chrome["cmdline_error"] == "nt-symbols:RuntimeError; nt:SymbolError"
    assert caplog.text.index("nt-symbols:RuntimeError") < caplog.text.index("nt:SymbolError")
    assert 10020 in {row[1] for row in rows}, "browsers must survive a total cmdline failure"


def test_netscan_not_implemented_degrades_to_recorded_skip(monkeypatch, tmp_path):
    # Task 4: XP-era NotImplementedError -> "network layer skipped, reason
    # recorded"; the run continues and every other row survives.
    import json
    from glasshouse.parsers.model import Action, Kind, Risk
    from glasshouse.parsers.scan import Hit
    jsonl_path = tmp_path / "out.jsonl"
    plugin = _plugin({"kernel": "nt", "skip-net": False, "stats": False, "jsonl": str(jsonl_path)})
    hit = Hit(0x20, Action("cdp", "command", "Page.navigate", Kind.NAVIGATE,
                           target="https://portal.example/login", risk=Risk.LOW))
    monkeypatch.setattr(controlplane.ControlPlane, "_candidates",
                        lambda self: iter([(SimpleNamespace(), 1, "python.exe", "", "controller", [])]))
    monkeypatch.setattr(controlplane.ControlPlane, "_scan_process",
                        lambda self, proc, pid, name: ([hit], {}))
    monkeypatch.setattr(controlplane.netscan.NetScan, "create_netscan_symbol_table",
                        classmethod(lambda cls, *a: (_ for _ in ()).throw(NotImplementedError("xp"))))
    plugin._transport_matches = []
    plugin._transport_names = {}
    plugin._incomplete_walks = set()
    plugin._handle_walk_budget_expired = False
    captured = {}

    class Grid:
        def __init__(self, columns, generator):
            captured["generator"] = generator

    monkeypatch.setattr(controlplane.renderers, "TreeGrid", Grid)
    plugin.run()
    rows = list(captured["generator"])
    records = [json.loads(line) for line in jsonl_path.read_text().splitlines()]
    skipped = [r for r in records if r["action"] == "network_layer_skipped"]
    assert len(skipped) == 1
    assert "network layer skipped" in skipped[0]["detail"]
    assert "NotImplementedError" in skipped[0]["detail"]
    assert any(r.get("method") == "Page.navigate" for r in records), "the rest of the run must survive"
    assert rows, "the tree grid must still yield rows"
