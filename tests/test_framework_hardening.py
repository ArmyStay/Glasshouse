"""Error-injection tests for Volatility-framework failure modes (Dec 2026 review).

Simulate add_process_layer returning None, get_type_map raising a symbol
error, and netscan symbol-table failure — proving the error handling is
intentional and informative, not accidental broad excepts.
"""
import logging
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "plugins"))
import volatility3.plugins
volatility3.plugins.__path__.append(str(ROOT / "plugins"))
from volatility3.framework import exceptions
from volatility3.plugins.glasshouse import controlplane


class _SymError(exceptions.SymbolError):
    def __init__(self):
        pass


def test_scan_process_skips_when_add_process_layer_returns_none(caplog):
    plugin = SimpleNamespace(config={"kernel": "nt"}, context=SimpleNamespace(layers={}))
    proc = SimpleNamespace(add_process_layer=lambda: None)
    with caplog.at_level(logging.WARNING):
        hits, stats = controlplane.ControlPlane._scan_process(plugin, proc, 4242, "python.exe")
    assert (hits, stats) == ([], {})
    assert "returned no layer" in caplog.text   # named cause, not a generic crash


def test_read_handles_distinguishes_symbol_failure_from_process_failure(monkeypatch, caplog):
    plugin = SimpleNamespace(config={"kernel": "nt"}, context=SimpleNamespace())
    proc = SimpleNamespace(ObjectTable=object())

    monkeypatch.setattr(controlplane.win_handles.Handles, "get_type_map",
                        classmethod(lambda cls, c, k: (_ for _ in ()).throw(_SymError())))
    with caplog.at_level(logging.WARNING):
        assert controlplane.ControlPlane._read_handles(plugin, proc, 4412) == []
    assert "ALL processes" in caplog.text  # symbol/version problem, not this process

    caplog.clear()
    monkeypatch.setattr(controlplane.win_handles.Handles, "get_type_map",
                        classmethod(lambda cls, c, k: (_ for _ in ()).throw(RuntimeError("boom"))))
    with caplog.at_level(logging.WARNING):
        assert controlplane.ControlPlane._read_handles(plugin, proc, 4412) == []
    assert "process-specific failure" in caplog.text


def test_netscan_symbol_failure_says_correlation_was_skipped_not_empty(monkeypatch, caplog):
    monkeypatch.setattr(controlplane.netscan.NetScan, "create_netscan_symbol_table",
                        classmethod(lambda cls, *a: (_ for _ in ()).throw(RuntimeError("no symbols"))))
    plugin = SimpleNamespace(context=SimpleNamespace(), config={"kernel": "nt"}, config_path="p")
    with caplog.at_level(logging.WARNING):
        assert controlplane.ControlPlane._network_actions(plugin, {}, {}) == []
    # The warning must not be mistakable for "no debug activity was found".
    assert "SKIPPED" in caplog.text
    assert "NOT evidence" in caplog.text


def test_no_redact_refuses_to_run_without_explicit_confirmation():
    plugin = SimpleNamespace(config={"no-redact": True})
    with pytest.raises(ValueError, match="confirm-no-redact"):
        controlplane.ControlPlane.run(plugin)
    # With the companion flag the run proceeds (generator is lazy; nothing consumed).
    plugin_ok = SimpleNamespace(config={"no-redact": True, "confirm-no-redact": True})
    controlplane.ControlPlane.run(plugin_ok)


def test_yara_triage_label_is_unmistakable():
    assert controlplane.YARA_TRIAGE_LABEL.startswith("TRIAGE SIGNAL ONLY")
    assert "not evidence of malicious activity" in controlplane.YARA_TRIAGE_LABEL
