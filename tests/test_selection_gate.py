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
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "plugins"))
import volatility3.plugins
volatility3.plugins.__path__.append(str(ROOT / "plugins"))
from volatility3.plugins.glasshouse import controlplane

REPORTS = ROOT / "reports" / "exp 1"


def _read_console_text(name):
    data = (REPORTS / name).read_bytes()
    return data.decode("utf-16", errors="replace").replace("\r\n", "\n")


def load_process_rows():
    """Real (pid, ppid, name, command) rows; pslist + pstree must agree."""
    pslist_rows = {}
    for line in _read_console_text("pslist.txt").split("\n"):
        match = re.match(r"^(\d+)\t(\d+)\t([^\t]+)\t", line)
        if match:
            pslist_rows[int(match.group(1))] = (int(match.group(2)), match.group(3))
    pstree_rows = {}
    for line in _read_console_text("pstree.txt").split("\n"):
        match = re.match(r"^(?:\*+\s+)?(\d+)\t(\d+)\t([^\t]+)\t", line)
        if match:
            pstree_rows[int(match.group(1))] = (int(match.group(2)), match.group(3))
    assert pslist_rows, "pslist.txt fixture produced no rows"
    assert set(pslist_rows) == set(pstree_rows), "pslist/pstree disagree on the process set"
    for pid in pslist_rows:
        assert pslist_rows[pid] == pstree_rows[pid], "pslist/pstree disagree for PID %d" % pid
    commands = {}
    for line in _read_console_text("cmdline.txt").split("\n"):
        parts = line.split("\t")
        if parts[0].isdigit() and len(parts) >= 3:
            commands[int(parts[0])] = "\t".join(parts[2:])
    return [(pid, ppid, name, commands.get(pid, ""))
            for pid, (ppid, name) in sorted(pslist_rows.items())]


class FakeProc(SimpleNamespace):
    def get_create_time(self):
        return self._created

    def get_exit_time(self):
        return self._exited


class FakePlugin(controlplane.ControlPlane):
    config = None
    context = None


def _plugin(config=None):
    plugin = FakePlugin.__new__(FakePlugin)
    plugin.config = config or {}
    plugin.context = SimpleNamespace()
    plugin._progress_callback = None
    return plugin


def install_fixture(monkeypatch, rows=None):
    """Wire the real process rows into the plugin's enumeration seams."""
    rows = rows if rows is not None else load_process_rows()
    procs = []
    for index, (pid, ppid, name, _command) in enumerate(rows):
        procs.append(FakeProc(UniqueProcessId=pid, InheritedFromUniqueProcessId=ppid,
                              ImageFileName=name, vol=SimpleNamespace(offset=0x1000 + index),
                              _created=None, _exited=None))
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
