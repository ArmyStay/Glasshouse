import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "plugins"))
import volatility3.plugins
volatility3.plugins.__path__.append(str(ROOT / "plugins"))
from volatility3.plugins.glasshouse import controlplane
from glasshouse.parsers.attribution import classify_process
from glasshouse.parsers.transport import HandleRef, classify_handle, match_transports


def test_classify_handle_sees_debug_pipes_only():
    assert classify_handle(HandleRef(1, 0x10, 0x1000, "File", r"\Device\NamedPipe\chrome.devtools.0")) == "debug_pipe"
    assert classify_handle(HandleRef(1, 0x10, 0x1000, "File", r"\Device\NamedPipe\playwright-transport")) == "debug_pipe"
    assert classify_handle(HandleRef(1, 0x10, 0x1000, "File", r"\Device\NamedPipe\ordinary")) == ""
    assert classify_handle(HandleRef(1, 0x10, 0x1000, "File", r"\Windows\System32\ntdll.dll")) == ""
    assert classify_handle(HandleRef(1, 0x10, 0x1000, "Section", "")) == ""
    # Hints match whole name segments, not substrings: "cdp" inside
    # "aBcDpq" is not a debug pipe.
    assert classify_handle(HandleRef(1, 0x10, 0x1000, "File", r"\Device\NamedPipe\x_aBcDpq")) == ""
    # Browser-internal IPC is never a debug transport.
    assert classify_handle(HandleRef(1, 0x10, 0x1000, "File", r"\Device\NamedPipe\mojo.7836.0.2.1")) == ""
    assert classify_handle(HandleRef(1, 0x10, 0x1000, "File", r"\Device\NamedPipe\crashpad_1234")) == ""


def test_shared_file_object_resolves_the_browsers_debug_pipe():
    # The review's claim shape: process 4412 holds handle 0x1c to the
    # browser's debug pipe — proven by two handles to one _FILE_OBJECT body.
    holder = HandleRef(4412, 0x1C, 0xFFFF9C8B0010, "File", "")
    browser_end = HandleRef(6104, 0x2B4, 0xFFFF9C8B0010, "File", "")
    matches = match_transports({4412: [holder], 6104: [browser_end]},
                               browser_pids={6104}, debug_pipe_pids={6104},
                               process_names={4412: "python.exe", 6104: "chrome.exe"})
    assert len(matches) == 1
    match = matches[0]
    assert match.kind == "shared_file_object"
    assert match.flags == ("shared_debug_transport_handle",)
    assert "PID 4412 handle 0x1c" in match.detail and "same pipe object 0xffff9c8b0010" in match.detail
    assert "chrome.exe PID 6104 handle 0x2b4" in match.detail
    assert "remote-debugging-pipe" in match.detail
    # Without transport context an unnamed shared object is suppressed:
    # inherited stdio handles look exactly like this and are not evidence.
    assert match_transports({4412: [holder], 6104: [browser_end]}, browser_pids={6104}) == []
    # A named cross-role pipe without debug shape is a candidate at most.
    ordinary_a = HandleRef(4412, 0x50, 0xF1, "File", r"\Device\NamedPipe\app.internal")
    ordinary_b = HandleRef(6104, 0x60, 0xF2, "File", r"\Device\NamedPipe\app.internal")
    quiet = match_transports({4412: [ordinary_a], 6104: [ordinary_b]}, browser_pids={6104})
    assert quiet and quiet[0].flags == ("shared_pipe_handle",)
    assert "candidate" in quiet[0].detail and quiet[0].confidence < 0.8


def test_shared_named_pipe_and_one_sided_debug_pipe():
    a = HandleRef(4412, 0x20, 0xA1, "File", r"\Device\NamedPipe\chrome.devtools.7")
    b = HandleRef(6104, 0x30, 0xB2, "File", r"\Device\NamedPipe\chrome.devtools.7")
    matches = match_transports({4412: [a], 6104: [b]}, browser_pids={6104})
    kinds = [m.kind for m in matches]
    assert kinds == ["shared_pipe_name"]  # matched refs are not re-reported one-sided
    lonely = HandleRef(3000, 0x40, 0xC3, "File", r"\Device\NamedPipe\playwright-xyz")
    assert [m.kind for m in match_transports({3000: [lonely]}, browser_pids={6104})] == ["debug_pipe"]


def test_clean_chrome_process_sharing_is_not_evidence():
    # Browser <-> renderer (or any browser<->browser) sharing, mojo or not,
    # is normal Chrome behavior with no debugging involved.
    mojo_a = HandleRef(6104, 0x10, 0xA1, "File", r"\Device\NamedPipe\mojo.7836.0.2.1")
    mojo_b = HandleRef(7000, 0x14, 0xB1, "File", r"\Device\NamedPipe\mojo.7836.0.2.1")
    crash_a = HandleRef(6104, 0x18, 0xA2, "File", r"\Device\NamedPipe\crashpad_5512")
    crash_b = HandleRef(7000, 0x1C, 0xB2, "File", r"\Device\NamedPipe\crashpad_5512")
    unnamed_a = HandleRef(6104, 0x20, 0xA3, "File", "")
    unnamed_b = HandleRef(7000, 0x24, 0xB3, "File", "")
    holds = {6104: [mojo_a, crash_a, unnamed_a], 7000: [mojo_b, crash_b, unnamed_b]}
    assert match_transports(holds, browser_pids={6104, 7000}, debug_pipe_pids={6104}) == []
    # Mojo/crashpad never match even cross-role.
    cross = HandleRef(4412, 0x28, 0xB1, "File", r"\Device\NamedPipe\mojo.7836.0.2.1")
    assert match_transports({6104: [mojo_b], 4412: [cross]}, browser_pids={6104},
                            debug_pipe_pids={6104}) == []


def test_unnamed_stdio_sharing_with_an_unrelated_process_is_not_a_transport():
    browser_end = HandleRef(6104, 0x2B4, 0xC1, "File", "")
    unrelated = HandleRef(500, 0x1C, 0xC1, "File", "")
    assert match_transports({6104: [browser_end], 500: [unrelated]}, browser_pids={6104}) == []


def test_shared_dll_objects_and_non_browser_pipes_do_not_match():
    dll_a = HandleRef(100, 0x10, 0xD0, "File", r"\Windows\System32\ntdll.dll")
    dll_b = HandleRef(6104, 0x20, 0xD0, "File", r"\Windows\System32\ntdll.dll")
    assert match_transports({100: [dll_a], 6104: [dll_b]}, browser_pids={6104}) == []
    shell_pipe = HandleRef(500, 0x8, 0xE0, "File", "")
    other_pipe = HandleRef(501, 0xC, 0xE0, "File", "")
    assert match_transports({500: [shell_pipe], 501: [other_pipe]}, browser_pids={6104}) == []


def test_kernel_signals_drive_selection_like_strong_child_signals():
    picked = classify_process("rundll32.exe", "rundll32.exe foo,bar", kernel_signals=["shared_debug_transport_handle"])
    assert picked.selected and picked.role == "uncertain"
    assert "shared_debug_transport_handle" in picked.evidence
    plain = classify_process("rundll32.exe", "rundll32.exe foo,bar")
    assert not plain.selected


class _FakeBody:
    def __init__(self, offset): self.vol = SimpleNamespace(offset=offset)

    def cast(self, _type): return SimpleNamespace(file_name_with_device=lambda: self._name)

    _name = ""


class _FakeEntry:
    def __init__(self, handle, offset, type_name, name):
        self.HandleValue = handle
        self.Body = _FakeBody(offset)
        self.Body._name = name
        self._type = type_name
        self.NameInfo = SimpleNamespace(Name=SimpleNamespace(String=name))

    def get_object_type(self, type_map, cookie): return self._type


def test_read_handles_walks_the_object_manager(monkeypatch):
    entries = [
        _FakeEntry(0x1C, 0xFFFF1000, "File", r"\Device\NamedPipe\chrome.devtools.0"),
        _FakeEntry(0x20, 0xFFFF2000, "Key", r"\REGISTRY\MACHINE\SOFTWARE"),
        _FakeEntry(0x24, 0xFFFF3000, "File", ""),
        object(),  # unparseable entry must be skipped, not fatal
    ]
    monkeypatch.setattr(controlplane.win_handles.Handles, "get_type_map",
                        classmethod(lambda cls, context, kernel_module_name: {}))
    monkeypatch.setattr(controlplane.win_handles.Handles, "find_cookie",
                        classmethod(lambda cls, context, kernel_module_name: None))
    monkeypatch.setattr(controlplane.win_handles.Handles, "handles",
                        classmethod(lambda cls, context, kernel_module_name, handle_table: iter(entries)))
    plugin = SimpleNamespace(context=SimpleNamespace(), config={"kernel": "nt"})
    rows = controlplane.ControlPlane._read_handles(plugin, SimpleNamespace(ObjectTable=object()), 4412)
    # Pipe-shaped File handles are kept first, so a cap can never drop them
    # ahead of unrelated objects; the unparseable entry is skipped.
    assert [(r.handle, r.object_name) for r in rows] == [
        (0x1C, r"\Device\NamedPipe\chrome.devtools.0"), (0x24, ""), (0x20, r"\REGISTRY\MACHINE\SOFTWARE")]
    assert rows[0].object_address == 0xFFFF1000 and rows[0].pid == 4412


def test_entry_cap_keeps_pipe_handles_ahead_of_registry_noise(monkeypatch):
    entries = [_FakeEntry(0x100 + i, 0xFFFF0000 + i, "Key", r"\REGISTRY\MACHINE\X" + str(i))
               for i in range(10)]
    entries.append(_FakeEntry(0x7FF, 0xFFFF9000, "File", r"\Device\NamedPipe\chrome.devtools.0"))
    monkeypatch.setattr(controlplane.win_handles.Handles, "get_type_map",
                        classmethod(lambda cls, context, kernel_module_name: {}))
    monkeypatch.setattr(controlplane.win_handles.Handles, "find_cookie",
                        classmethod(lambda cls, context, kernel_module_name: None))
    monkeypatch.setattr(controlplane.win_handles.Handles, "handles",
                        classmethod(lambda cls, context, kernel_module_name, handle_table: iter(entries)))
    monkeypatch.setattr(controlplane, "HANDLE_ENTRY_CAP", 3)
    plugin = SimpleNamespace(context=SimpleNamespace(), config={"kernel": "nt"})
    rows = controlplane.ControlPlane._read_handles(plugin, SimpleNamespace(ObjectTable=object()), 4412)
    assert [row.handle for row in rows] == [0x7FF, 0x100, 0x101]


def test_handle_transport_rows_shape():
    holder = HandleRef(4412, 0x1C, 0xFFFF1000, "File", "")
    end = HandleRef(6104, 0x2B4, 0xFFFF1000, "File", "")
    matches = match_transports({4412: [holder], 6104: [end]}, browser_pids={6104}, debug_pipe_pids={6104})
    rows = controlplane.handle_transport_rows(matches, {4412: "python.exe", 6104: "chrome.exe"})
    assert len(rows) == 1
    row = rows[0]
    assert row["source"] == "handles" and row["offset"] is None
    assert row["method"] == "HANDLE.shared_file_object"
    assert row["framework"] == "kernel" and row["role_evidence"] == ["shared_debug_transport_handle"]
    assert "handle=0x1c" in row["target"] and "handle=0x2b4" in row["target"]
    assert row["risk"] == "medium" and row["confidence"] == 0.8


def test_handle_transport_rows_survive_malformed_matches():
    empty = SimpleNamespace(kind="shared_pipe_name", detail="d", refs=[],
                            flags=["shared_pipe_name"], confidence=0.6)
    broken = object()  # no refs attribute at all
    rows = controlplane.handle_transport_rows([empty, broken], {})
    assert rows == []  # skipped with a warning, never a run-killing IndexError


def test_annotate_hit_survives_unexpected_action_shapes():
    hit = SimpleNamespace(region=SimpleNamespace(path="page.html", protection="rwx"),
                          action=object())  # no add_flag, no confidence
    controlplane.ControlPlane._annotate_hit(hit)  # must not raise
    ok = SimpleNamespace(region=SimpleNamespace(path="", protection=""),
                         action=SimpleNamespace(confidence=1.0,
                                                add_flag=lambda *a, **k: None))
    controlplane.ControlPlane._annotate_hit(ok)  # normal path still fine


def test_read_handles_time_box_stops_a_pathological_table(monkeypatch):
    def _infinite():
        while True:
            yield _FakeEntry(0x10, 0xFFFF1000, "File", r"\Device\NamedPipe\x")

    monkeypatch.setattr(controlplane.win_handles.Handles, "get_type_map",
                        classmethod(lambda cls, context, kernel_module_name: {}))
    monkeypatch.setattr(controlplane.win_handles.Handles, "find_cookie",
                        classmethod(lambda cls, context, kernel_module_name: None))
    monkeypatch.setattr(controlplane.win_handles.Handles, "handles",
                        classmethod(lambda cls, context, kernel_module_name, handle_table: _infinite()))
    plugin = SimpleNamespace(context=SimpleNamespace(), config={"kernel": "nt"})
    rows = controlplane.ControlPlane._read_handles(plugin, SimpleNamespace(ObjectTable=object()),
                                                  4412, time_budget=0)
    assert rows == []  # the wall-clock budget stopped the walk; the run continues


def test_transport_walk_rows_skip_unrelated_processes():
    proc = object()
    rows = [
        (proc, 10, "chrome.exe", "chrome.exe --remote-debugging-pipe", 7),
        (proc, 7, "evil.exe", "", None),
        (proc, 3, "svchost.exe", "", None),
        (proc, 5, "node.exe", "", None),
    ]
    by_pid = {row[1]: row for row in rows}
    children = {7: [("chrome.exe", "chrome.exe --remote-debugging-pipe")]}
    picked = {row[1] for row in
              controlplane.ControlPlane._transport_walk_rows(rows, by_pid, children, "auto")}
    # browser, its parent, and a runtime-shaped process are worth walking;
    # an unrelated service is not (a real dump has hundreds of those).
    assert picked == {10, 7, 5}


def test_juggler_pipes_hint_as_debug_transport():
    # Playwright's Firefox transport (-juggler-pipe) shares a juggler-named
    # pipe with the driver; the name hint plus the pipe flag makes it strong.
    driver = HandleRef(4412, 0x1C, 0xFFFF1000, "File", r"\Device\NamedPipe\juggler-4412")
    browser = HandleRef(6104, 0x2B4, 0xFFFF1000, "File", r"\Device\NamedPipe\juggler-4412")
    matches = match_transports({4412: [driver], 6104: [browser]}, browser_pids={6104},
                               process_names={4412: "python.exe", 6104: "firefox.exe"},
                               debug_pipe_pids={6104})
    assert matches and "shared_debug_transport_handle" in matches[0].flags
