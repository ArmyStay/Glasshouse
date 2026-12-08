import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "plugins"))
import volatility3.plugins
volatility3.plugins.__path__.append(str(ROOT / "plugins"))
from volatility3.plugins.glasshouse import controlplane
from glasshouse.parsers.model import Action, Kind, Risk
from glasshouse.parsers.scan import Hit


class FakeListener:
    def __init__(self, pid, port):
        self.pid, self.LocalPort = pid, port
    def get_owner_pid(self): return self.pid
    def get_local_address(self): return "127.0.0.1"


class FakeEndpoint(FakeListener):
    def __init__(self, pid, port, remote_port, state="ESTABLISHED"):
        super().__init__(pid, port)
        self.RemotePort = remote_port
        self.State = SimpleNamespace(description=state)
    def get_remote_address(self): return "127.0.0.1"


def test_browser_connection_is_not_mislabeled_as_debug_listener(monkeypatch):
    # This models Volatility's inheritance detail: every endpoint is also a listener.
    class EndpointSubclass(FakeEndpoint):
        pass
    objs = [EndpointSubclass(10, 54000, 443), EndpointSubclass(11, 54001, 9333), EndpointSubclass(10, 9333, 0, "LISTEN")]
    monkeypatch.setattr(controlplane.network, "_TCP_ENDPOINT", EndpointSubclass)
    monkeypatch.setattr(controlplane.network, "_TCP_LISTENER", FakeListener)
    monkeypatch.setattr(controlplane.netscan.NetScan, "create_netscan_symbol_table", lambda *args: "table")
    monkeypatch.setattr(controlplane.netscan.NetScan, "scan", lambda *args: iter(objs))
    plugin = SimpleNamespace(context=object(), config={"kernel": "kernel"}, config_path="path")
    browser = {10: ("chrome.exe", "chrome.exe --remote-debugging-port=9333")}

    process_info = {10: browser[10], 11: ("python.exe", "python.exe driver.py")}
    rows = controlplane.ControlPlane._network_actions(plugin, browser, process_info)
    listener_rows = [row for row in rows if row[2].method == "TCP.debug_listener"]
    client_rows = [row for row in rows if row[2].method == "TCP.debug_client"]
    assert len(listener_rows) == 1
    assert listener_rows[0][2].kind.value == Kind.NETWORK.value
    assert "debug_port_listener" in listener_rows[0][2].flags
    assert len(client_rows) == 1 and client_rows[0][0] == 11
    # The browser's ordinary established connection is not emitted.
    assert all(row[0] != 10 or row[2].method == "TCP.debug_listener" for row in rows)


def test_ephemeral_debug_port_zero_correlates_actual_loopback_listener(monkeypatch):
    monkeypatch.setattr(controlplane.network, "_TCP_ENDPOINT", FakeEndpoint)
    monkeypatch.setattr(controlplane.netscan.NetScan, "create_netscan_symbol_table", lambda *args: "table")
    objs = [FakeEndpoint(10, 49211, 0, "LISTEN"), FakeEndpoint(11, 51000, 49211, "ESTABLISHED")]
    monkeypatch.setattr(controlplane.netscan.NetScan, "scan", lambda *args: iter(objs))
    plugin = SimpleNamespace(context=object(), config={"kernel": "kernel"}, config_path="path")
    browser = {10: ("chrome.exe", "chrome.exe --remote-debugging-port=0")}
    rows = controlplane.ControlPlane._network_actions(plugin, browser, {11: ("python.exe", "driver")})
    assert any(row[2].method == "TCP.debug_listener" and "debug_port_ephemeral" in row[2].flags for row in rows)
    assert any(row[0] == 11 and row[2].method == "TCP.debug_client" for row in rows)


def test_all_hits_preserves_each_duplicate_offset_and_default_groups():
    action = Action("cdp", "command", "Page.navigate", Kind.NAVIGATE, risk=Risk.LOW)
    hits = [Hit(0x10, action), Hit(0x20, action)]
    grouped = controlplane.aggregate_hits(hits)
    assert len(grouped) == 1 and grouped[0][0].offset == 0x10 and grouped[0][1] == 2
    ungrouped = controlplane.aggregate_hits(hits, all_hits=True)
    assert [(hit.offset, count) for hit, count in ungrouped] == [(0x10, 1), (0x20, 1)]


def test_listener_without_debug_command_line_is_not_reported_as_control_plane(monkeypatch):
    monkeypatch.setattr(controlplane.network, "_TCP_ENDPOINT", FakeEndpoint)
    monkeypatch.setattr(controlplane.network, "_TCP_LISTENER", FakeListener)
    monkeypatch.setattr(controlplane.netscan.NetScan, "create_netscan_symbol_table", lambda *args: "table")
    monkeypatch.setattr(controlplane.netscan.NetScan, "scan", lambda *args: iter([FakeListener(5, 8080)]))
    plugin = SimpleNamespace(context=object(), config={"kernel": "kernel"}, config_path="path")
    rows = controlplane.ControlPlane._network_actions(plugin, {5: ("chrome.exe", "chrome.exe")}, {5: ("chrome.exe", "chrome.exe")})
    assert rows == []
