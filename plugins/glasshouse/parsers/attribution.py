"""Conservative process-role classification without Volatility dependencies."""
from __future__ import annotations
from dataclasses import dataclass
from typing import List

BROWSER_NAMES = frozenset({
    "chrome.exe", "msedge.exe", "brave.exe", "opera.exe", "opera_gx.exe",
    "vivaldi.exe", "chromium.exe", "firefox.exe", "comet.exe", "atlas.exe",
    "msedgewebview2.exe", "electron.exe",
})
RUNTIME_NAMES = frozenset({
    "node.exe", "python.exe", "pythonw.exe", "py.exe", "powershell.exe",
    "pwsh.exe", "java.exe", "javaw.exe", "ruby.exe", "deno.exe", "bun.exe",
})
CONTROLLER_MARKERS = (
    "playwright", "puppeteer", "selenium", "webdriver", "browser-use",
    "stagehand", "skyvern", "claude", "cursor", "windsurf", "remote-debugging", "cdp",
)

@dataclass(frozen=True)
class ProcessClassification:
    role: str
    selected: bool
    evidence: List[str]


def classify_process(name: str, command: str, scope: str = "auto") -> ProcessClassification:
    """Return a transparent coarse role and whether the process is in scope.

    A runtime executable alone is not proof that it controls a browser. In
    auto mode we select browsers, runtimes with controller markers, and
    marker-matching unknown processes (labeled uncertain), but not every
    unrelated Python/Node/Java process on the machine.
    """
    image = (name or "").lower().rsplit("\\", 1)[-1]
    lower = (command or "").lower()
    evidence = []
    is_browser = image in BROWSER_NAMES
    if is_browser:
        evidence.append("browser_image_name")
    has_debug_arg = "--remote-debugging-port" in lower or "--remote-debugging-pipe" in lower
    if has_debug_arg:
        evidence.append("remote_debugging_argument")
        # Chromium-family launch switches are browser evidence only when the
        # image itself is browser-like. Otherwise keep attribution uncertain.
        if image in BROWSER_NAMES:
            is_browser = True
    is_runtime = image in RUNTIME_NAMES
    if is_runtime:
        evidence.append("runtime_image_name")
    markers = [word for word in CONTROLLER_MARKERS if word in lower]
    if markers:
        evidence.extend("commandline_marker:" + marker for marker in markers)

    if is_browser:
        role = "browser"
    elif is_runtime and markers:
        role = "controller"
    elif markers or has_debug_arg:
        role = "uncertain"
    elif is_runtime:
        role = "runtime"
        evidence.append("no_controller_marker")
    else:
        role = "uncertain"
        evidence.append("no_role_evidence")

    if scope == "all":
        selected = True
    elif scope == "browsers":
        selected = role == "browser"
    elif scope == "controllers":
        selected = role in ("controller", "uncertain") and bool(markers or has_debug_arg)
    else:  # auto
        selected = role in ("browser", "controller", "uncertain") and bool(markers or has_debug_arg or role == "browser")
    return ProcessClassification(role, selected, evidence)
