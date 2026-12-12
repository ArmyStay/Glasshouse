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
    """Models the real TcpL object: members are Port/LocalAddr/InetAF/Owner.

    A bare _TCP_LISTENER has NO LocalPort, NO State, and NO AddrInfo (see the
    volatility3 netscan symbol tables), and its get_local_address() raises on
    the missing AddrInfo — the member-name mismatch is exactly how real bare
    listeners used to be dropped silently.
    """

    def __init__(self, pid, port):
        self.pid, self.Port = pid, port
    def get_owner_pid(self): return self.pid
    def get_local_address(self): raise AttributeError("AddrInfo")
    def dual_stack_sockets(self): yield "v4", "127.0.0.1", "*"


class FakeEndpoint(FakeListener):
    """Models the real TcpE object: LocalPort/RemotePort/State + AddrInfo."""

    def __init__(self, pid, port, remote_port, state="ESTABLISHED"):
        super().__init__(pid, port)
        self.LocalPort, self.RemotePort = port, remote_port
        self.State = SimpleNamespace(description=state)
    def get_local_address(self): return "127.0.0.1"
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


def test_browser_listener_without_debug_flag_is_reported_as_possible_inprocess_cdp(monkeypatch):
    # Review (Dec 2026): CDP-Enable-BOF turns CDP on inside a running browser
    # at runtime, leaving a listener and no command-line flag at all.  The old
    # behaviour (silence) was a blind spot; the listener is now reported as a
    # lower-confidence observation with an explicit no_debug_port_flag marker.
    monkeypatch.setattr(controlplane.network, "_TCP_ENDPOINT", FakeEndpoint)
    monkeypatch.setattr(controlplane.network, "_TCP_LISTENER", FakeListener)
    monkeypatch.setattr(controlplane.netscan.NetScan, "create_netscan_symbol_table", lambda *args: "table")
    monkeypatch.setattr(controlplane.netscan.NetScan, "scan", lambda *args: iter([FakeListener(5, 8080)]))
    plugin = SimpleNamespace(context=object(), config={"kernel": "kernel"}, config_path="path")
    rows = controlplane.ControlPlane._network_actions(plugin, {5: ("chrome.exe", "chrome.exe")}, {5: ("chrome.exe", "chrome.exe")})
    assert [row[2].method for row in rows] == ["TCP.debug_listener"]
    row = rows[0][2]
    assert "no_debug_port_flag" in row.flags and "debug_port_listener" in row.flags
    assert row.confidence < 0.7


def test_remote_client_of_zero_bound_browser_is_reported_inbound(monkeypatch):
    # A remote client of a browser bound to 0.0.0.0 shows up as the browser's
    # accepted socket; the old loopback-only client pass returned nothing.
    objs = [FakeEndpoint(10, 9333, 51000, "LISTEN"), FakeEndpoint(10, 9333, 53000, "ESTABLISHED")]
    objs[1].get_remote_address = lambda: "203.0.113.9"
    monkeypatch.setattr(controlplane.network, "_TCP_ENDPOINT", FakeEndpoint)
    monkeypatch.setattr(controlplane.netscan.NetScan, "create_netscan_symbol_table", lambda *args: "table")
    monkeypatch.setattr(controlplane.netscan.NetScan, "scan", lambda *args: iter(objs))
    plugin = SimpleNamespace(context=object(), config={"kernel": "kernel"}, config_path="path")
    browser = {10: ("chrome.exe", "chrome.exe --remote-debugging-port=9333")}
    rows = controlplane.ControlPlane._network_actions(plugin, browser, browser)
    clients = [row for row in rows if row[2].method == "TCP.debug_client"]
    assert len(clients) == 1
    assert "inbound_debug_connection" in clients[0][2].flags
    assert "203.0.113.9" in clients[0][2].detail


def test_loopback_variants_are_all_recognised_as_debug_clients(monkeypatch):
    for remote in ("127.0.0.2", "::ffff:127.0.0.1", "127.0.0.1"):
        objs = [FakeEndpoint(10, 49000, 0, "LISTEN"), FakeEndpoint(11, 51000, 49000, "ESTABLISHED")]
        objs[1].get_remote_address = lambda r=remote: r
        monkeypatch.setattr(controlplane.network, "_TCP_ENDPOINT", FakeEndpoint)
        monkeypatch.setattr(controlplane.netscan.NetScan, "create_netscan_symbol_table", lambda *args: "table")
        monkeypatch.setattr(controlplane.netscan.NetScan, "scan", lambda *args: iter(objs))
        plugin = SimpleNamespace(context=object(), config={"kernel": "kernel"}, config_path="path")
        rows = controlplane.ControlPlane._network_actions(plugin, {10: ("chrome.exe", "chrome.exe --remote-debugging-port=0")},
                                                         {11: ("python.exe", "driver")})
        clients = [row for row in rows if row[2].method == "TCP.debug_client" and row[0] == 11]
        assert len(clients) == 1, remote
        assert "non_loopback_debug_target" not in clients[0][2].flags


def test_bare_listener_real_member_shape_matches_expected_ports(monkeypatch):
    # Regression: bare TcpL objects expose Port, not LocalPort. Reading
    # LocalPort raised AttributeError on every real bare listener and the
    # malformed-object counter silently dropped them ("never matched").
    monkeypatch.setattr(controlplane.network, "_TCP_ENDPOINT", FakeEndpoint)
    monkeypatch.setattr(controlplane.network, "_TCP_LISTENER", FakeListener)
    monkeypatch.setattr(controlplane.netscan.NetScan, "create_netscan_symbol_table", lambda *a: "t")
    monkeypatch.setattr(controlplane.netscan.NetScan, "scan", lambda *a: iter([FakeListener(10, 9333)]))
    plugin = SimpleNamespace(context=object(), config={"kernel": "k"}, config_path="p")
    browser = {10: ("chrome.exe", "chrome.exe --remote-debugging-port=9333")}
    rows = controlplane.ControlPlane._network_actions(plugin, browser, browser)
    assert [r[2].method for r in rows] == ["TCP.debug_listener"]
    row = rows[0][2]
    assert row.confidence == 0.7
    assert "no_debug_port_flag" not in row.flags
    assert row.target == "127.0.0.1:9333"  # recovered via the listener address fallback


def test_malformed_netscan_objects_are_counted_not_fatal(monkeypatch):
    monkeypatch.setattr(controlplane.network, "_TCP_ENDPOINT", FakeEndpoint)
    monkeypatch.setattr(controlplane.network, "_TCP_LISTENER", FakeListener)
    monkeypatch.setattr(controlplane.netscan.NetScan, "create_netscan_symbol_table", lambda *a: "t")
    objs = [object(), FakeListener(5, 8080)]  # one unparseable, one valid
    monkeypatch.setattr(controlplane.netscan.NetScan, "scan", lambda *a: iter(objs))
    plugin = SimpleNamespace(context=object(), config={"kernel": "k"}, config_path="p")
    rows = controlplane.ControlPlane._network_actions(plugin, {5: ("chrome.exe", "chrome.exe")}, {})
    assert [r[2].method for r in rows] == ["TCP.debug_listener"]  # valid object still reported


def test_firefox_debugger_server_port_correlates_listener(monkeypatch):
    # Firefox's RDP flag is -start-debugger-server [port]; its listener must
    # reach the same debug_listener scoring as a Chromium --remote-debugging-port.
    monkeypatch.setattr(controlplane.network, "_TCP_ENDPOINT", FakeEndpoint)
    monkeypatch.setattr(controlplane.network, "_TCP_LISTENER", FakeListener)
    monkeypatch.setattr(controlplane.netscan.NetScan, "create_netscan_symbol_table", lambda *a: "t")
    monkeypatch.setattr(controlplane.netscan.NetScan, "scan", lambda *a: iter([FakeListener(10, 6022)]))
    plugin = SimpleNamespace(context=object(), config={"kernel": "k"}, config_path="p")
    browser = {10: ("firefox.exe", "firefox.exe -start-debugger-server 6022")}
    rows = controlplane.ControlPlane._network_actions(plugin, browser, browser)
    assert [r[2].method for r in rows] == ["TCP.debug_listener"]
    row = rows[0][2]
    assert row.confidence == 0.7 and "no_debug_port_flag" not in row.flags


def test_client_endpoint_pairs_with_the_listener_owner(monkeypatch):
    # Kernel socket pairing: the client row names BOTH owners —
    # "PID A is the client of PID B's debug port" — instead of only saying
    # that a listener exists.  Pairing is by TCP structures: the endpoint's
    # RemotePort equals the listener's Port and the addresses are compatible.
    monkeypatch.setattr(controlplane.network, "_TCP_ENDPOINT", FakeEndpoint)
    monkeypatch.setattr(controlplane.netscan.NetScan, "create_netscan_symbol_table", lambda *args: "table")
    objs = [FakeEndpoint(6104, 9222, 0, "LISTEN"), FakeEndpoint(4412, 51000, 9222, "ESTABLISHED")]
    monkeypatch.setattr(controlplane.netscan.NetScan, "scan", lambda *args: iter(objs))
    plugin = SimpleNamespace(context=object(), config={"kernel": "kernel"}, config_path="path")
    browser = {6104: ("chrome.exe", "chrome.exe --remote-debugging-port=9222")}
    rows = controlplane.ControlPlane._network_actions(plugin, browser, {4412: ("python.exe", "driver")})
    clients = [row for row in rows if row[2].method == "TCP.debug_client"]
    assert len(clients) == 1
    assert "PID 4412 is the client of PID 6104's debug port 9222" in clients[0][2].detail
    assert "debug_client_pairing" in clients[0][2].flags
    assert clients[0][2].confidence == 0.65


def test_client_pair_to_flagless_listener_stays_weak(monkeypatch):
    # Same pairing against a listener with no debugging flag (in-process CDP /
    # Chrome 136+ default profile): the pair is still evidence of a live
    # debug channel, but stays at the weak no_debug_port_flag tier.
    monkeypatch.setattr(controlplane.network, "_TCP_ENDPOINT", FakeEndpoint)
    monkeypatch.setattr(controlplane.netscan.NetScan, "create_netscan_symbol_table", lambda *args: "table")
    objs = [FakeEndpoint(6104, 9222, 0, "LISTEN"), FakeEndpoint(4412, 51000, 9222, "ESTABLISHED")]
    monkeypatch.setattr(controlplane.netscan.NetScan, "scan", lambda *args: iter(objs))
    plugin = SimpleNamespace(context=object(), config={"kernel": "kernel"}, config_path="path")
    browser = {6104: ("chrome.exe", "chrome.exe")}
    rows = controlplane.ControlPlane._network_actions(plugin, browser, {4412: ("python.exe", "driver")})
    clients = [row for row in rows if row[2].method == "TCP.debug_client"]
    assert len(clients) == 1
    assert "PID 4412 is the client of PID 6104's debug port 9222" in clients[0][2].detail
    assert "no_debug_port_flag" in clients[0][2].flags
    assert clients[0][2].confidence == 0.45


def test_socket_pair_resolved_by_4tuple_without_declared_port(monkeypatch):
    # The socket pair is the gate; the cmdline port is corroboration only.
    # A flagless listener (in-process CDP enablement — nothing to grep for)
    # paired over the full 4-tuple still names both owners and carries
    # socket_4tuple_pair, at the honest no_debug_port_flag tier.  The port is
    # ABSENT from every command line here.
    monkeypatch.setattr(controlplane.network, "_TCP_ENDPOINT", FakeEndpoint)
    monkeypatch.setattr(controlplane.netscan.NetScan, "create_netscan_symbol_table", lambda *args: "table")
    objs = [FakeEndpoint(6104, 9222, 0, "LISTEN"),
            FakeEndpoint(4412, 51000, 9222, "ESTABLISHED"),
            FakeEndpoint(6104, 9222, 51000, "ESTABLISHED")]
    monkeypatch.setattr(controlplane.netscan.NetScan, "scan", lambda *args: iter(objs))
    plugin = SimpleNamespace(context=object(), config={"kernel": "kernel"}, config_path="path")
    browser = {6104: ("chrome.exe", "chrome.exe")}
    rows = controlplane.ControlPlane._network_actions(plugin, browser, {4412: ("python.exe", "driver")})
    clients = [row for row in rows if row[0] == 4412]
    assert len(clients) == 1
    assert "PID 4412 is the client of PID 6104's debug port 9222" in clients[0][2].detail
    assert "socket_4tuple_pair" in clients[0][2].flags
    assert "no_debug_port_flag" in clients[0][2].flags
    assert "connection_state_established" in clients[0][2].flags
    assert clients[0][2].confidence == 0.45


def test_socket_pair_with_weak_connection_state_is_flagged(monkeypatch):
    # A paired socket whose client side is TIME_WAIT is weaker evidence than
    # ESTABLISHED on both ends — the weaker state is named in flags, not
    # hidden in prose, and the established tier only applies when both ends
    # say ESTABLISHED.
    monkeypatch.setattr(controlplane.network, "_TCP_ENDPOINT", FakeEndpoint)
    monkeypatch.setattr(controlplane.netscan.NetScan, "create_netscan_symbol_table", lambda *args: "table")
    objs = [FakeEndpoint(6104, 9222, 0, "LISTEN"),
            FakeEndpoint(4412, 51000, 9222, "TIME_WAIT"),
            FakeEndpoint(6104, 9222, 51000, "ESTABLISHED")]
    monkeypatch.setattr(controlplane.netscan.NetScan, "scan", lambda *args: iter(objs))
    plugin = SimpleNamespace(context=object(), config={"kernel": "kernel"}, config_path="path")
    browser = {6104: ("chrome.exe", "chrome.exe --remote-debugging-port=9222")}
    rows = controlplane.ControlPlane._network_actions(plugin, browser, {4412: ("python.exe", "driver")})
    client = next(row for row in rows if row[0] == 4412)
    assert "socket_4tuple_pair" in client[2].flags
    assert "connection_state_weak" in client[2].flags
    assert "connection_state_established" not in client[2].flags
    assert client[2].confidence == 0.65


def test_declared_port_with_missing_listener_is_corroborated_not_paired(monkeypatch):
    # Netscan lost the listener row but the client endpoint survives: the
    # cmdline-declared port corroborates the endpoint (cmdline_port_corroborated),
    # the row says the listener owner was not identified — it does NOT invent
    # a pair.
    monkeypatch.setattr(controlplane.network, "_TCP_ENDPOINT", FakeEndpoint)
    monkeypatch.setattr(controlplane.netscan.NetScan, "create_netscan_symbol_table", lambda *args: "table")
    objs = [FakeEndpoint(4412, 51000, 9222, "ESTABLISHED")]
    monkeypatch.setattr(controlplane.netscan.NetScan, "scan", lambda *args: iter(objs))
    plugin = SimpleNamespace(context=object(), config={"kernel": "kernel"}, config_path="path")
    browser = {6104: ("chrome.exe", "chrome.exe --remote-debugging-port=9222")}
    rows = controlplane.ControlPlane._network_actions(plugin, browser, {4412: ("python.exe", "driver")})
    client = next(row for row in rows if row[0] == 4412)
    assert "cmdline_port_corroborated" in client[2].flags
    assert "socket_4tuple_pair" not in client[2].flags
    assert "listener owner not identified" in client[2].detail


def test_known_browser_service_port_is_not_reported_as_debug_listener(monkeypatch):
    # Chrome's Cast (8008/8009), mDNS (5353) and SSDP (1900) listeners used to
    # become no_debug_port_flag rows on every image.
    monkeypatch.setattr(controlplane.network, "_TCP_ENDPOINT", FakeEndpoint)
    monkeypatch.setattr(controlplane.network, "_TCP_LISTENER", FakeListener)
    monkeypatch.setattr(controlplane.netscan.NetScan, "create_netscan_symbol_table", lambda *args: "table")
    monkeypatch.setattr(controlplane.netscan.NetScan, "scan",
                        lambda *args: iter([FakeListener(5, 8008), FakeListener(5, 8080)]))
    plugin = SimpleNamespace(context=object(), config={"kernel": "kernel"}, config_path="path")
    browser = {5: ("chrome.exe", "chrome.exe")}
    rows = controlplane.ControlPlane._network_actions(plugin, browser, browser)
    assert [row[2].target.rsplit(":", 1)[-1] for row in rows] == ["8080"]
    assert plugin._network_service_ports == {8008: 1}
