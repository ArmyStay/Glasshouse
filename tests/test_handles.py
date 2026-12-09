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
    # Same evidence without pipe-transport context stays a candidate claim.
    quiet = match_transports({4412: [holder], 6104: [browser_end]}, browser_pids={6104})
    assert quiet and quiet[0].flags == ("shared_pipe_handle",)
    assert "candidate" in quiet[0].detail


def test_shared_named_pipe_and_one_sided_debug_pipe():
    a = HandleRef(4412, 0x20, 0xA1, "File", r"\Device\NamedPipe\chrome.devtools.7")
    b = HandleRef(6104, 0x30, 0xB2, "File", r"\Device\NamedPipe\chrome.devtools.7")
    matches = match_transports({4412: [a], 6104: [b]}, browser_pids={6104})
    kinds = [m.kind for m in matches]
    assert kinds == ["shared_pipe_name"]  # matched refs are not re-reported one-sided
    lonely = HandleRef(3000, 0x40, 0xC3, "File", r"\Device\NamedPipe\playwright-xyz")
    assert [m.kind for m in match_transports({3000: [lonely]}, browser_pids={6104})] == ["debug_pipe"]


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
    assert [(r.handle, r.object_name) for r in rows] == [
        (0x1C, r"\Device\NamedPipe\chrome.devtools.0"), (0x20, r"\REGISTRY\MACHINE\SOFTWARE"), (0x24, "")]
    assert rows[0].object_address == 0xFFFF1000 and rows[0].pid == 4412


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
