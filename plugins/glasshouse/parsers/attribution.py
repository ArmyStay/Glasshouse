"""Conservative process-role classification without Volatility dependencies."""
from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional
import re

BROWSER_NAMES = frozenset({
    "chrome.exe", "msedge.exe", "brave.exe", "opera.exe", "opera_gx.exe",
    "vivaldi.exe", "chromium.exe", "firefox.exe", "iexplore.exe", "iexplore", "comet.exe", "atlas.exe",
    "msedgewebview2.exe", "electron.exe", "headless_shell.exe",
    "chrome-headless-shell.exe", "chromium-headless-shell.exe",
})
RUNTIME_NAMES = frozenset({
    "node.exe", "python.exe", "pythonw.exe", "py.exe", "powershell.exe",
    "pwsh.exe", "java.exe", "javaw.exe", "ruby.exe", "deno.exe", "bun.exe",
})
CONTROLLER_MARKERS = (
    "playwright", "ms-playwright", "puppeteer", "selenium", "webdriver", "browser-use",
    "stagehand", "skyvern", "claude", "cursor", "windsurf", "remote-debugging", "cdp",
)


def image_from_command(command: str) -> str:
    """Best-effort argv[0] image name from a Windows command line.

    ``EPROCESS.ImageFileName`` holds only 15 bytes, so names like
    ``msedgewebview2.exe`` arrive truncated.  The PEB command line carries
    the full path; unquoted paths with spaces are recovered by extending the
    first token through the first ``.exe``.
    """
    cmd = (command or "").strip()
    if not cmd:
        return ""
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        token = cmd[1:end] if end > 0 else cmd[1:]
    else:
        exe = cmd.lower().find(".exe")
        token = cmd[: exe + 4] if 0 <= exe <= 260 else cmd.split(" ", 1)[0]
    return token.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower()


def _names_consistent(kernel_name: str, cmd_name: str) -> bool:
    """True when the kernel name is a truncation of the command-line name (or equal)."""
    if not kernel_name or not cmd_name:
        return True
    return cmd_name.startswith(kernel_name) or kernel_name.startswith(cmd_name)


def is_browser_image(image: str) -> bool:
    """Known browser image, tolerating the 15-byte EPROCESS name truncation.

    ``ImageFileName`` is cut at 15 bytes (``msedgewebview2.exe`` arrives as
    ``msedgewebview2``), so a long enough prefix of a known browser name is
    the same image.  Short names must match exactly to avoid over-matching.
    """
    if not image:
        return False
    if image in BROWSER_NAMES:
        return True
    return len(image) >= 10 and any(entry.startswith(image) for entry in BROWSER_NAMES)


def derive_child_signals(children: "Iterable[Tuple[str, str]]") -> List[str]:
    """Evidence signals from spawned children of a process.

    A runtime that spawned a browser carrying a debug transport (or another
    controller) drove that browser: this is what selects an *unlabelled*
    ``python.exe run_agent.py`` whose own command line says nothing.
    """
    signals: List[str] = []
    for name, command in children:
        child_image = image_from_command(command) or (name or "").lower().rsplit("\\", 1)[-1]
        child_command = (command or "").lower()
        if is_browser_image(child_image):
            if "--remote-debugging-port" in child_command or "--remote-debugging-pipe" in child_command:
                signals.append("child_browser_debug_transport")
            else:
                signals.append("child_is_browser")
        for marker in CONTROLLER_MARKERS:
            if marker == "cdp":
                if re.search(r"(?<![a-z0-9])cdp(?![a-z0-9])", child_command) and "child_marker:cdp" not in signals:
                    signals.append("child_marker:cdp")
            elif marker in child_command and "child_marker:" + marker not in signals:
                signals.append("child_marker:" + marker)
    return signals


@dataclass(frozen=True)
class ProcessClassification:
    role: str
    selected: bool
    evidence: List[str]
    reason: Optional[str] = None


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
    child_signals: Optional[List[str]] = None,
    kernel_signals: Optional[List[str]] = None,
    loopback_listener: bool = False,
) -> ProcessClassification:
    """Return a transparent coarse role, selection, and parent/child evidence.

    Parent relationships strengthen attribution but never erase their evidence:
    the child role is still reported with explicit parent flags.  The kernel
    ``ImageFileName`` is authoritative but truncated to 15 bytes, so the
    command line's argv[0] is used to recover full image names; when the two
    disagree beyond truncation, that mismatch is itself evidence (the PEB
    command line is writable by the process).
    """
    image = (name or "").lower().rsplit("\\", 1)[-1]
    cmd_image = image_from_command(command)
    parent_image = (parent_name or "").lower().rsplit("\\", 1)[-1]
    lower = (command or "").lower()
    evidence: List[str] = []
    is_browser = is_browser_image(image) or is_browser_image(cmd_image)
    is_firefox = image == "firefox.exe" or cmd_image == "firefox.exe"
    is_runtime = image in RUNTIME_NAMES or cmd_image in RUNTIME_NAMES
    if is_browser:
        evidence.append("browser_image_name")
        if is_firefox:
            evidence.append("browser_unparsed:firefox")
        if image in ("iexplore.exe", "iexplore") or cmd_image in ("iexplore.exe", "iexplore"):
            evidence.append("browser_unparsed:iexplore")
        if image not in BROWSER_NAMES and cmd_image in BROWSER_NAMES:
            evidence.append("browser_cmdline_image_name")
    if is_runtime:
        evidence.append("runtime_image_name")
    if len(image) >= 15 and cmd_image.startswith(image[:15]):
        evidence.append("kernel_image_name_truncated")
    elif not _names_consistent(image, cmd_image) and cmd_image:
        evidence.append("cmdline_image_mismatch")

    has_debug_port = "--remote-debugging-port" in lower
    has_debug_pipe = "--remote-debugging-pipe" in lower
    if re.search(r"--remote-debugging-pipe=cbor(?:\s|$)", lower):
        evidence.append("binary_cbor_transport_not_carved")
    # Gecko/WebKit automation transports: Playwright drives its Firefox build
    # over Juggler (-juggler-pipe / -juggler=PORT) and its WebKit build over
    # --inspector-pipe; stock Firefox uses -marionette (geckodriver) or
    # -start-debugger-server [port] (RDP).  We identify these sessions —
    # we do not parse their protocols.
    gecko_debug_args = tuple(marker for needle, marker in (
        ("juggler", "juggler"),
        ("inspector-pipe", "webkit-inspector-pipe"),
        ("marionette", "firefox-marionette"),
        ("start-debugger-server", "firefox-debugger-server"),
    ) if needle in lower)
    has_debug_arg = has_debug_port or has_debug_pipe or bool(gecko_debug_args)
    if has_debug_port:
        evidence.extend(("remote_debugging_argument", "debug_port_transport"))
    if has_debug_pipe:
        evidence.extend(("remote_debugging_argument", "debug_pipe_transport"))
    evidence.extend("browser_debug_argument:" + marker for marker in gecko_debug_args)
    markers = _markers(lower)
    evidence.extend("commandline_marker:" + marker for marker in markers)

    parent_is_browser = is_browser_image(parent_image)
    parent_is_runtime = parent_image in RUNTIME_NAMES
    parent_markers = _markers(parent_command)
    if parent_is_browser:
        evidence.append("parent_is_browser")
    if parent_is_runtime:
        evidence.append("parent_is_runtime")
    evidence.extend("parent_marker:" + marker for marker in parent_markers)
    child_signals = list(child_signals or ())
    evidence.extend(child_signals)
    # Kernel handle evidence (shared pipe objects, debug-pipe handles) is as
    # strong as a marked child: it is an object-manager fact, not a name.
    kernel_signals = list(kernel_signals or ())
    evidence.extend(kernel_signals)
    kernel_selected = bool(kernel_signals)
    # "child_is_browser" alone is weak (shells launch browsers too); a debug
    # transport or controller marker in a child is strong, and a runtime
    # spawning anything browser-shaped is still worth scanning.
    strong_child_signals = [signal for signal in child_signals if signal != "child_is_browser"]
    child_selected = bool(strong_child_signals) or (is_runtime and bool(child_signals))

    if is_browser:
        role = "browser"
    elif is_runtime and (markers or parent_is_browser or child_signals or kernel_signals):
        role = "controller"
    elif markers or has_debug_arg or kernel_signals:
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
    parent_of_browser = "child_is_browser" in child_signals
    reason = None
    if scope == "all":
        selected = True
        reason = "include: scope=all"
    elif scope == "browsers":
        selected = role == "browser"
        reason = ("include: browser_image" if selected
                  else "excluded: not a known browser image (scope=browsers)")
    elif scope == "controllers":
        selected = (role in ("controller", "uncertain") and bool(markers or has_debug_arg or parent_is_browser or child_selected or kernel_selected)) or parent_runtime_controller
        reason = ("include: controller_scope_match" if selected
                  else "excluded: no controller or driver-chain evidence (scope=controllers)")
    else:
        # Default scope, in order: known browser images; a debug-transport
        # command line; children of a browser; parents of a browser; loopback
        # listener owners.  A browser image alone is always in scope, and its
        # parents and children come with it: the driver chain must never be
        # silently dropped (the empty default-scope run on the real image did
        # exactly that).  The reason names the first matching rule so every
        # included or excluded process is self-explaining.
        if role == "browser":
            reason = "include: browser_image"
        elif has_debug_arg:
            reason = "include: debug_transport_command_line"
        elif parent_is_browser:
            reason = "include: child_of_browser"
        elif parent_of_browser:
            reason = "include: parent_of_browser"
        elif loopback_listener:
            reason = "include: loopback_listener_owner"
        elif markers or parent_runtime_controller or child_selected or kernel_selected:
            reason = "include: controller_or_kernel_evidence"
        else:
            reason = ("excluded: not a known browser image; no debug-transport command line; "
                      "not a child of a browser; not a parent of a browser; "
                      "not a loopback listener owner; no controller or kernel evidence")
        selected = reason.startswith("include:")
    return ProcessClassification(role, selected, evidence, reason)
