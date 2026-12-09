"""Prove the Glasshouse adapter still loads — without a memory image.

The first Windows run must not be the place where a stale import or a
changed requirement signature surfaces.  This check is pure loading work:

1. import the volatility3 distribution,
2. import the ControlPlane plugin class (the adapter),
3. call ``ControlPlane.get_requirements()``,
4. instantiate a config object from the requirement defaults, the way the
   CLI would build one.

It never opens an image.  ``lab/check.ps1 -SelfCheck`` and
``tests/test_adapter_import.py`` both run :func:`self_check`.
"""
from __future__ import annotations

import os
import sys


def self_check():
    """Load the adapter and its config; raise on any failure. Returns a summary dict."""
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    plugins_dir = os.path.join(repo_root, "plugins")
    if plugins_dir not in sys.path:
        sys.path.insert(0, plugins_dir)
    import volatility3  # noqa: F401  — the distribution must import
    import volatility3.plugins
    if plugins_dir not in volatility3.plugins.__path__:
        volatility3.plugins.__path__.append(plugins_dir)

    from volatility3.framework.interfaces import configuration as ic
    from volatility3.plugins.glasshouse.controlplane import ControlPlane

    requirements = ControlPlane.get_requirements()
    if not requirements:
        raise AssertionError("ControlPlane.get_requirements() returned nothing")
    names = []
    for requirement in requirements:
        if not isinstance(requirement, ic.RequirementInterface):
            raise AssertionError(f"requirement {requirement!r} is not a RequirementInterface")
        names.append(requirement.name)
    if "kernel" not in names:
        raise AssertionError("the kernel ModuleRequirement is missing from get_requirements()")

    # Instantiate the config the way the CLI does: a HierarchicalDict seeded
    # with the requirement defaults (not a memory image — just the schema).
    config = ic.HierarchicalDict()
    for requirement in requirements:
        config[requirement.name] = getattr(requirement, "default", None)
    if config.get("kernel") not in (None, False, ""):
        raise AssertionError("kernel default should be unset until a module is chosen")

    return {"requirements": names, "config_keys": sorted(config.keys())}


if __name__ == "__main__":
    try:
        summary = self_check()
    except Exception as exc:  # noqa: BLE001 — the point is to report any failure
        print(f"SELF-CHECK FAILED: {type(exc).__name__}: {exc}")
        raise SystemExit(1)
    print("SELF-CHECK OK: volatility3 imports, ControlPlane loads, "
          f"{len(summary['requirements'])} requirements, config instantiated "
          f"({', '.join(summary['requirements'])})")
    raise SystemExit(0)
