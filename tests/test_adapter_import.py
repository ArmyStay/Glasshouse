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


def test_package_imports_without_the_volatility_plugin_namespace():
    # `pip install .` exposes the library as top-level `glasshouse`; the
    # intra-package imports must therefore be relative, or that layout is
    # unimportable even though `vol -p ./plugins` works.
    import subprocess, sys
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run(
        [sys.executable, "-c", "import glasshouse.controlplane as c; print(c.ControlPlane.__name__)"],
        cwd=str(root), env={"PYTHONPATH": str(root / "plugins"), "PATH": "/usr/bin:/bin"},
        capture_output=True, text=True, timeout=120,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ControlPlane"


def test_plugin_imports_through_the_volatility_plugin_path():
    # The supported run path: Volatility discovers `volatility3.plugins.*`
    # from the directory passed with `-p`, not from sys.path.
    from pathlib import Path
    import volatility3.plugins
    root = Path(__file__).resolve().parents[1]
    if str(root / "plugins") not in volatility3.plugins.__path__:
        volatility3.plugins.__path__.append(str(root / "plugins"))
    import volatility3.plugins.glasshouse.controlplane as controlplane
    assert controlplane.ControlPlane.__name__ == "ControlPlane"
