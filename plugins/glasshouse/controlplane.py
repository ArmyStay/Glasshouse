"""Recover browser automation control-plane traces from Windows memory."""
from __future__ import annotations
import json

from volatility3.framework import interfaces, renderers
from volatility3.framework.renderers import format_hints
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.plugins.windows import cmdline, netscan, pslist
from volatility3.framework.symbols.windows.extensions import network
from volatility3.plugins.glasshouse.parsers.model import Action, Kind, Risk
from volatility3.plugins.glasshouse.parsers import cdp, playwright
from volatility3.plugins.glasshouse.parsers.scan import MemoryScanner, Region

_BROWSER = {"chrome.exe", "msedge.exe", "brave.exe", "opera.exe", "opera_gx.exe", "vivaldi.exe", "chromium.exe", "firefox.exe", "comet.exe", "atlas.exe", "msedgewebview2.exe", "electron.exe"}
_RUNTIME = {"node.exe", "python.exe", "pythonw.exe", "py.exe", "powershell.exe", "pwsh.exe", "java.exe", "javaw.exe", "ruby.exe", "deno.exe", "bun.exe"}
_KEYWORDS = ("playwright", "puppeteer", "selenium", "webdriver", "remote-debugging", "browser-use", "stagehand", "skyvern", "agent", "claude", "cursor", "windsurf", "cdp")

class ControlPlane(interfaces.plugins.PluginInterface):
    """Scan likely browser and controller processes, returning normalized events."""
    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls):
        return [
            requirements.ModuleRequirement(name="kernel", description="Windows kernel", architectures=["Intel32", "Intel64"]),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(3, 0, 0)),
            requirements.ListRequirement(name="pid", description="Limit to these process IDs", element_type=int, optional=True),
            requirements.ChoiceRequirement(name="scope", description="Processes to scan", choices=["auto", "browsers", "controllers", "all"], default="auto", optional=True),
            requirements.BooleanRequirement(name="include-shared", description="Include image-backed/shared memory", default=False, optional=True),
            requirements.BooleanRequirement(name="no-redact", description="Disable secret redaction", default=False, optional=True),
            requirements.BooleanRequirement(name="all-calls", description="Include otherwise noisy Playwright calls", default=False, optional=True),
            requirements.BooleanRequirement(name="skip-net", description="Skip best-effort netscan correlation", default=False, optional=True),
            requirements.IntRequirement(name="max-region-mb", description="Maximum VAD size to scan", default=512, optional=True),
            requirements.StringRequirement(name="jsonl", description="Optional JSON Lines output path", optional=True),
        ]

    def _candidates(self):
        kernel = self.context.modules[self.config["kernel"]]
        pid_filter = pslist.PsList.create_pid_filter(self.config.get("pid", None))
        scope = self.config.get("scope", "auto")
        for proc in pslist.PsList.list_processes(context=self.context, kernel_module_name=self.config["kernel"], filter_func=pid_filter):
            pid = int(proc.UniqueProcessId)
            try: name = utility.array_to_string(proc.ImageFileName).lower()
            except Exception: name = "unknown.exe"
            try: command = cmdline.CmdLine.get_cmdline(self.context, kernel.symbol_table_name, proc) or ""
            except Exception: command = ""
            lower = command.lower()
            is_browser = name in _BROWSER or "--remote-debugging-port" in lower or "--remote-debugging-pipe" in lower
            is_runtime = name in _RUNTIME
            is_controller = is_runtime and any(word in lower for word in _KEYWORDS)
            if scope == "browsers": keep = is_browser
            elif scope == "controllers": keep = is_controller or any(word in lower for word in _KEYWORDS)
            elif scope == "all": keep = True
            else: keep = is_browser or is_runtime or is_controller or any(word in lower for word in _KEYWORDS)
            if keep: yield proc, pid, name, command, "browser" if is_browser else "controller" if is_controller else "runtime"

    def _network_actions(self, browser_pids):
        """Best-effort socket correlation; unsupported pool layouts fail closed."""
        kernel_name = self.config["kernel"]
        try:
            table = netscan.NetScan.create_netscan_symbol_table(self.context, kernel_name, self.config_path)
            objects = list(netscan.NetScan.scan(self.context, kernel_name, table))
        except Exception:
            return []
        actions = []
        debug_ports = set()
        endpoints = []
        for obj in objects:
            try:
                if isinstance(obj, network._TCP_ENDPOINT):
                    pid = int(obj.get_owner_pid())
                    local_addr, local_port = str(obj.get_local_address()), int(obj.LocalPort)
                    remote_addr, remote_port = str(obj.get_remote_address()), int(obj.RemotePort)
                    endpoints.append((pid, local_addr, local_port, remote_addr, remote_port, obj))
                    try: state_name = str(obj.State.description).upper()
                    except Exception: state_name = ""
                    if pid in browser_pids and "LISTEN" in state_name:
                        debug_ports.add(local_port)
                elif isinstance(obj, network._TCP_LISTENER):
                    pid = int(obj.get_owner_pid())
                    if pid in browser_pids:
                        debug_ports.add(int(obj.LocalPort))
            except Exception:
                continue
        for pid, local_addr, local_port, remote_addr, remote_port, obj in endpoints:
            try: state = obj.State.description
            except Exception: state = "endpoint"
            associated = pid in browser_pids or (remote_port in debug_ports and remote_addr in ("127.0.0.1", "::1", "localhost"))
            if not associated: continue
            detail = f"{local_addr}:{local_port} -> {remote_addr}:{remote_port} ({state})"
            flags = ["debug_port_socket"] if local_port in debug_ports or remote_port in debug_ports else []
            actions.append((pid, browser_pids.get(pid, "unknown.exe"), Action("network", "observation", "TCP.endpoint", Kind.NETWORK,
                            target=f"{local_addr}:{local_port}", detail=detail,
                            risk=Risk.MEDIUM if flags else Risk.LOW, flags=flags, confidence=.65)))
        # Preserve browser-owned listeners too: they reveal a local debugging endpoint.
        for obj in objects:
            try:
                if isinstance(obj, network._TCP_LISTENER) and int(obj.get_owner_pid()) in browser_pids:
                    pid, port = int(obj.get_owner_pid()), int(obj.LocalPort)
                    actions.append((pid, browser_pids[pid], Action("network", "observation", "TCP.listener", Kind.NETWORK,
                                    target=f"{obj.get_local_address()}:{port}", detail="browser-owned listening socket",
                                    risk=Risk.MEDIUM, flags=["debug_port_listener"], confidence=.7)))
            except Exception:
                continue
        return actions

    def _scan_process(self, proc):
        try: layer_name = proc.add_process_layer()
        except Exception: return []
        layer = self.context.layers[layer_name]
        try: vad_root = proc.get_vad_root()
        except Exception: return []
        regions = []
        for vad in vad_root.traverse():
            try:
                start, size, private = int(vad.get_start()), int(vad.get_size()), bool(vad.get_private_memory())
                path = str(vad.get_file_name())
                regions.append(Region(start, size, private, path))
            except Exception: continue
        max_region = max(1, int(self.config.get("max-region-mb", 512))) * 1024 * 1024
        scanner = MemoryScanner(lambda off, length: layer.read(off, length, pad=True), regions,
                                parsers=(cdp, playwright), max_region=max_region,
                                include_shared=self.config.get("include-shared", False),
                                redact=not self.config.get("no-redact", False), all_calls=self.config.get("all-calls", False))
        return list(scanner.scan())

    def run(self):
        columns = [(name, kind) for name, kind in (("PID", int), ("Process", str), ("Role", str), ("Time", int), ("Framework", str), ("Action", str), ("Method", str), ("Target", str), ("Detail", str), ("Risk", str), ("Flags", str), ("Count", int), ("Offset", format_hints.Hex))]
        def generate():
            all_records = []
            candidates = list(self._candidates())
            browser_pids = {pid: name for _proc, pid, name, _command, role in candidates if role == "browser"}
            for proc, pid, name, command, role in candidates:
                hits = self._scan_process(proc)
                counts = {}
                for hit in hits:
                    key = hit.action.key()
                    if key not in counts: counts[key] = [hit, 0]
                    counts[key][1] += 1
                for hit, count in counts.values():
                    action = hit.action
                    record = {"pid": pid, "process": name, "role": role, "time": action.timestamp_ms, "framework": action.framework,
                              "action": action.kind.value, "method": action.method, "target": action.target, "detail": action.detail,
                              "risk": action.risk.value, "flags": action.flags, "count": count, "offset": hit.offset,
                              "session": action.session, "message_id": action.message_id, "source": action.source, "confidence": action.confidence}
                    all_records.append(record)
            if not self.config.get("skip-net", False):
                for pid, name, action in self._network_actions(browser_pids):
                    all_records.append({"pid": pid, "process": name, "role": "network", "time": None,
                        "framework": action.framework, "action": action.kind.value, "method": action.method,
                        "target": action.target, "detail": action.detail, "risk": action.risk.value,
                        "flags": action.flags, "count": 1, "offset": 0, "session": "",
                        "message_id": None, "source": "netscan", "confidence": action.confidence})
            all_records.sort(key=lambda r: (r["time"] is None, r["time"] or 0, r["pid"], r["offset"]))
            jsonl_path = self.config.get("jsonl")
            if jsonl_path:
                try:
                    with open(jsonl_path, "w", encoding="utf-8") as output:
                        for record in all_records: output.write(json.dumps(record, ensure_ascii=False) + "\n")
                except OSError as exc:
                    self.context.layers  # keep plugin state untouched; report below as a row
                    yield (0, (0, "glasshouse", "error", 0, "", "jsonl_error", "", "", str(exc), "info", "", 0, 0))
            for index, row in enumerate(all_records):
                yield (0, (row["pid"], row["process"], row["role"], row["time"] or 0, row["framework"], row["action"], row["method"],
                           row["target"][:256], row["detail"][:512], row["risk"], ",".join(row["flags"]), row["count"], format_hints.Hex(row["offset"])))
                if self._progress_callback: self._progress_callback(int((index + 1) * 100 / max(1, len(all_records))), "Scanning browser control-plane artifacts")
        return renderers.TreeGrid(columns, generate())
