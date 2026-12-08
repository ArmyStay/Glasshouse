"""Conservative process-role classification without Volatility dependencies."""
from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional
import re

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
    "playwright", "ms-playwright", "puppeteer", "selenium", "webdriver", "browser-use",
    "stagehand", "skyvern", "claude", "cursor", "windsurf", "remote-debugging", "cdp",
)


@dataclass(frozen=True)
class ProcessClassification:
    role: str
    selected: bool
    evidence: List[str]


def _markers(command: str) -> List[str]:
    lower = (command or "").lower()
    found = []
    for marker in CONTROLLER_MARKERS:
        if marker == "cdp":
            if re.search(r"(?<![a-z0-9])cdp(?![a-z0-9])", lower):
                found.append(marker)
        elif marker in lower:
            found.append(marker)
    if re.search(r"--user-data-dir(?:=|\s+)[\"']?[^\"']*(?:%temp%|\\temp\\|/temp/)", lower):
        found.append("user_data_dir_temp")
    return found


def classify_process(
    name: str,
    command: str,
    scope: str = "auto",
    parent_name: Optional[str] = None,
    parent_command: str = "",
) -> ProcessClassification:
    """Return a transparent coarse role, selection, and parent evidence.

    Parent relationships strengthen attribution but never erase their evidence:
    the child role is still reported with explicit parent flags.
    """
    image = (name or "").lower().rsplit("\\", 1)[-1]
    parent_image = (parent_name or "").lower().rsplit("\\", 1)[-1]
    lower = (command or "").lower()
    evidence: List[str] = []
    is_browser = image in BROWSER_NAMES
    is_firefox = image == "firefox.exe"
    is_runtime = image in RUNTIME_NAMES
    if is_browser:
        evidence.append("browser_image_name")
        if is_firefox:
            evidence.append("browser_unparsed:firefox")
    if is_runtime:
        evidence.append("runtime_image_name")

    has_debug_port = "--remote-debugging-port" in lower
    has_debug_pipe = "--remote-debugging-pipe" in lower
    has_debug_arg = has_debug_port or has_debug_pipe
    if has_debug_port:
        evidence.extend(("remote_debugging_argument", "debug_port_transport"))
    if has_debug_pipe:
        evidence.extend(("remote_debugging_argument", "debug_pipe_transport"))
    markers = _markers(lower)
    evidence.extend("commandline_marker:" + marker for marker in markers)

    parent_is_browser = parent_image in BROWSER_NAMES
    parent_is_runtime = parent_image in RUNTIME_NAMES
    parent_markers = _markers(parent_command)
    if parent_is_browser:
        evidence.append("parent_is_browser")
    if parent_is_runtime:
        evidence.append("parent_is_runtime")
    evidence.extend("parent_marker:" + marker for marker in parent_markers)

    if is_browser:
        role = "browser"
    elif is_runtime and (markers or parent_is_browser):
        role = "controller"
    elif markers or has_debug_arg:
        role = "uncertain"
    elif is_runtime:
        role = "runtime"
        evidence.append("no_controller_marker")
    else:
        role = "uncertain"
        evidence.append("no_role_evidence")

    # Browser children launched by a marked runtime are explicitly selected;
    # their role remains browser, preserving the relationship in evidence.
    parent_runtime_controller = is_browser and parent_is_runtime and bool(parent_markers)
    if scope == "all":
        selected = True
    elif scope == "browsers":
        selected = role == "browser"
    elif scope == "controllers":
        selected = (role in ("controller", "uncertain") and bool(markers or has_debug_arg or parent_is_browser)) or parent_runtime_controller
    else:
        selected = role in ("browser", "controller", "uncertain") and bool(
            markers or has_debug_arg or role == "browser" or parent_is_browser or parent_runtime_controller
        )
    return ProcessClassification(role, selected, evidence)
