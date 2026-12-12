"""Normalize MCP tool-call records from agent memory (agent intent).

Playwright MCP and Chrome DevTools MCP are the dominant ways agents drive
browsers.  A recovered ``{"jsonrpc":"2.0","id":N,"method":"tools/call",
"params":{"name":"browser_click","arguments":{"element":"Login button",
"ref":"s1e3"}}}`` is direct evidence of *agent intent*: which click was the
agent's.  The ``correlate_agent_intent`` helper then links tool calls to the
Playwright/CDP actions that executed them, by kind and timestamp proximity.
"""
from __future__ import annotations

import re
from typing import Any, Iterable, List, Optional, Tuple

from .model import Action, Kind, Risk
from .redact import redact_text, redact_typed, redact_url, sanitize_text, redact_script, redact_key
from . import anchors, cdp

NAME = "mcp"
ANCHOR = re.compile(rb'"method"\s*:\s*"tools/call"')
#: Escape-tolerant form: ``"\\u006dethod":"tools/call"`` and a tool call
#: smuggled as an escaped JSON string.  Without it a client could hide every
#: MCP record from the scanner by unicode-escaping one key.
ANCHOR_EVADED = re.compile(
    (
        anchors.json_string("method") + r"\s*:\s*" + anchors.json_string("tools/call")
    ).encode("ascii")
)
LEVELS = 0

#: Tool name (Playwright MCP / Chrome DevTools MCP style) -> kind and risk.
_TOOL_KIND = {
    "navigate": (Kind.NAVIGATE, Risk.LOW),
    "click": (Kind.CLICK, Risk.LOW),
    "type": (Kind.TYPE, Risk.MEDIUM),
    "press_key": (Kind.TYPE, Risk.MEDIUM),
    "fill_form": (Kind.TYPE, Risk.MEDIUM),
    "fill": (Kind.TYPE, Risk.MEDIUM),
    "handle_dialog": (Kind.TYPE, Risk.LOW),
    "evaluate_script": (Kind.EVALUATE, Risk.MEDIUM),
    "evaluate": (Kind.EVALUATE, Risk.MEDIUM),  # Playwright MCP: browser_evaluate
    "run_script": (Kind.EVALUATE, Risk.MEDIUM),
    "take_screenshot": (Kind.SCREENSHOT, Risk.MEDIUM),
    "take_snapshot": (Kind.READ_PAGE, Risk.MEDIUM),
    "snapshot": (Kind.READ_PAGE, Risk.MEDIUM),
    "pdf": (Kind.EXPORT, Risk.MEDIUM),
    "new_page": (Kind.NEW_TARGET, Risk.INFO),
    "new_tab": (Kind.NEW_TARGET, Risk.INFO),
    "select_option": (Kind.SELECT, Risk.LOW),
    "upload_file": (Kind.UPLOAD, Risk.HIGH),
    "set_file_input_files": (Kind.UPLOAD, Risk.HIGH),
    "browser_file_upload": (Kind.UPLOAD, Risk.HIGH),
}


def _normalize_tool(name: str) -> str:
    return name[len("browser_"):] if name.startswith("browser_") else name


def parse(obj: Any, redact: bool = True, **_ignored) -> Optional[Action]:
    """Normalize a recovered MCP tools/call request into an Action."""
    if not isinstance(obj, dict) or obj.get("method") != "tools/call":
        return None
    params = obj.get("params")
    if not isinstance(params, dict) or not isinstance(params.get("name"), str):
        return None
    tool = params["name"]
    arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
    kind, risk = _TOOL_KIND.get(_normalize_tool(tool), (Kind.OTHER, Risk.INFO))
    message_id = obj.get("id") if isinstance(obj.get("id"), int) and not isinstance(obj.get("id"), bool) else None

    element = arguments.get("element") or arguments.get("target") or arguments.get("selector") or ""
    ref = arguments.get("ref") or ""
    target_parts = []
    if element:
        target_parts.append("element=" + sanitize_text(str(element)))
    if ref:
        target_parts.append("ref=" + sanitize_text(str(ref)))
    target = " ".join(target_parts)

    detail = ""
    if kind == Kind.NAVIGATE and isinstance(arguments.get("url"), str):
        target = redact_url(arguments["url"], redact) if redact else sanitize_text(arguments["url"])
    elif kind == Kind.TYPE:
        if _normalize_tool(tool) == "press_key":
            detail = redact_key(arguments.get("key", ""), redact)
        typed = arguments.get("text") or arguments.get("value") or ""
        if typed:
            detail = redact_typed(str(typed), str(element) + " " + str(arguments.get("name", "")), redact) if redact else sanitize_text(str(typed))
    elif kind == Kind.EVALUATE and isinstance(arguments.get("function"), str):
        detail = redact_script(arguments["function"], redact)
    elif arguments:
        shown = []
        for key, value in sorted(arguments.items()):
            if key in ("text", "value"):
                shown.append(key + "=[REDACTED]" if redact else key + "=" + sanitize_text(str(value)))
            else:
                shown.append(key + "=" + redact_text(str(value), redact)[:80])
        detail = ", ".join(shown)[:400]

    action = Action("mcp", "call", "tools/call:" + tool, kind, target, detail, risk,
                    flags=["agent_intent", "mcp_tool_call"], session="mcp",
                    message_id=message_id, confidence=0.9)
    if kind == Kind.EVALUATE:
        cdp.add_sensitive_js_flags(action, arguments.get("function", ""))
    if kind == Kind.UPLOAD:
        action.add_flag("file_upload", Risk.HIGH)
    wall_time = arguments.get("wallTime") if isinstance(arguments, dict) else None
    if isinstance(wall_time, (int, float)) and 1e12 < wall_time < 4e12:
        action.timestamp_ms = int(wall_time)
    return action


def correlate_agent_intent(records: Iterable[Any], window_ms: int = 5000,
                           ambiguity_ms: int = 100) -> List[Tuple[Any, Any]]:
    """Link MCP tool calls to the protocol actions that executed them.

    An MCP ``browser_click`` and the ``Locator.click`` / ``Input.dispatchMouseEvent``
    it produced share a kind and sit within a small timestamp window in the
    same process.  Both sides get the ``agent_correlated`` flag and the tool
    call's element description is copied into the protocol action's detail,
    answering "which click was the agent's".  Only timestamped, same-kind,
    nearest pairs within ``window_ms`` are linked; this is a heuristic lead.

    A page can drive the same protocol, so records flagged as rendering
    untrusted page content are never correlated, and two equally close
    candidates mean the ordering is unknown: the call is marked
    ``agent_correlation_ambiguous`` instead of being attached to a guess.
    """
    records = list(records)
    tool_calls = [r for r in records if r.action.framework == "mcp" and r.action.timestamp_ms is not None]
    protocol = [r for r in records
                if r.action.framework in ("playwright", "cdp")
                and r.action.timestamp_ms is not None
                and r.action.direction != "response"
                and "renderer_content_may_be_untrusted" not in r.action.flags
                and r.action.kind in (Kind.NAVIGATE, Kind.CLICK, Kind.TYPE, Kind.EVALUATE, Kind.SCREENSHOT)]
    pairs = []
    used = set()
    for call in sorted(tool_calls, key=lambda item: (item.pid, item.action.timestamp_ms)):
        candidates = [
            r for r in protocol
            if r.pid == call.pid and r.action.kind == call.action.kind
            and id(r) not in used
            and abs(r.action.timestamp_ms - call.action.timestamp_ms) <= window_ms
        ]
        if not candidates:
            continue
        candidates.sort(key=lambda item: abs(item.action.timestamp_ms - call.action.timestamp_ms))
        if len(candidates) > 1:
            best = abs(candidates[0].action.timestamp_ms - call.action.timestamp_ms)
            second = abs(candidates[1].action.timestamp_ms - call.action.timestamp_ms)
            if second - best <= ambiguity_ms:
                call.action.add_flag("agent_correlation_ambiguous")
                continue
        match = candidates[0]
        used.add(id(match))
        call.action.add_flag("agent_correlated")
        match.action.add_flag("agent_correlated")
        if call.action.target and call.action.target not in match.action.detail:
            match.action.detail = sanitize_text(
                (match.action.detail + "; " if match.action.detail else "") + "agent tool " + call.action.method + " " + call.action.target
            )[:512]
        pairs.append((call, match))
    # Exact navigation target is a useful lead when MCP has no wall clock,
    # but equality is not proof of execution (nor proof of ordering).
    for call in records:
        a = call.action
        if a.framework != "mcp" or a.timestamp_ms is not None or a.kind != Kind.NAVIGATE or not a.target:
            continue
        candidates = [r for r in records if r.pid == call.pid and r.action.framework in ("playwright", "cdp")
                      and r.action.direction != "response" and r.action.kind == Kind.NAVIGATE
                      and "renderer_content_may_be_untrusted" not in r.action.flags
                      and r.action.target == a.target and id(r) not in used]
        if len(candidates) == 1:
            match = candidates[0]
            used.add(id(match))
            a.add_flag("possible_agent_intent_exact_target")
            match.action.add_flag("possible_agent_intent_exact_target")
            pairs.append((call, match))
    return pairs
