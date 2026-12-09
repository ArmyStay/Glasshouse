"""The adapter must load without a memory image (lab/check.ps1 -SelfCheck twin)."""
import importlib.util
import sys
from pathlib import Path

import pytest

pytest.importorskip("volatility3")

ROOT = Path(__file__).resolve().parents[1]


def _load_self_check():
    spec = importlib.util.spec_from_file_location(
        "adapter_self_check", ROOT / "tools" / "adapter_self_check.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["adapter_self_check"] = module
    spec.loader.exec_module(module)
    return module


def test_adapter_imports_and_instantiates_config_without_an_image():
    module = _load_self_check()
    summary = module.self_check()
    assert "kernel" in summary["requirements"]
    assert "kernel" in summary["config_keys"]
