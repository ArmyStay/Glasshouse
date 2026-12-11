"""Normalize Playwright protocol instrumentation records."""
from __future__ import annotations
import re
from typing import Any, Optional
from .model import Action, Kind, Risk
from .redact import redact_path, redact_text, redact_typed, redact_url, sanitize_text, redact_script, redact_key
from . import anchors, cdp

ANCHOR = re.compile(rb'"apiName"\s*:\s*"[A-Za-z][A-Za-z0-9_.$]{1,60}"')
#: Escape-tolerant form of the anchor (unicode-escaped keys, escaped quotes),
#: run only near escape markers; see the anchors module.
ANCHOR_EVADED = re.compile(
    (
        anchors.json_string("apiName") + r"\s*:\s*"
        + anchors.json_quote()
        + anchors.escaped_class("[A-Za-z]")
        + anchors.escaped_class("[A-Za-z0-9_.$]") + "{1,60}"
        + anchors.json_quote()
    ).encode("ascii")
)
LEVELS = 1
_NOISE = ("waitFor", "wait_for", "setViewportSize", "set_viewport_size", "emulateMedia", "emulate_media", "focus", "blur")
_ALIASES = {
    "newCdpSession": "newCDPSession",
}

def _normalized_name(name: str) -> str:
    """Map Python Playwright snake_case names to the shared camelCase table."""
    if "_" in name:
        head, *tail = name.split("_")
        name = head + "".join(part[:1].upper() + part[1:] for part in tail if part)
    return _ALIASES.get(name, name)

def parse(obj: Any, redact: bool = True, include_events: bool = True, include_other: bool = True, all_calls: bool = False) -> Optional[Action]:
    if not isinstance(obj, dict): return None
    meta = obj.get("metadata")
    if not isinstance(meta, dict) or meta.get("internal") is True or not isinstance(meta.get("apiName"), str): return None
    api = meta["apiName"]
    raw_name = api.rsplit(".", 1)[-1]
    name = _normalized_name(raw_name)
    params = obj.get("params", {})
    if not isinstance(params, dict): return None
    if not all_calls and name.startswith(_NOISE): return None
    if name == "send" and "CDPSession" in api:
        message = {"id": obj.get("id", 1), "method": params.get("method"), "params": params.get("params", {}), "sessionId": obj.get("guid", "")}
        action = cdp.parse(message, redact=redact, include_other=include_other)
        if action:
            action.framework = "playwright"
            action.session = str(obj.get("guid", ""))
            return _metadata(action, obj, meta, redact)
        return None
    rules = {
        "goto": (Kind.NAVIGATE, Risk.LOW, "url", ""), "goBack": (Kind.NAVIGATE, Risk.LOW, "url", ""), "goForward": (Kind.NAVIGATE, Risk.LOW, "url", ""), "reload": (Kind.NAVIGATE, Risk.LOW, "url", ""),
        "fill": (Kind.TYPE, Risk.MEDIUM, "selector", "value"), "type": (Kind.TYPE, Risk.MEDIUM, "selector", "text"), "press": (Kind.TYPE, Risk.MEDIUM, "selector", "key"), "insertText": (Kind.TYPE, Risk.MEDIUM, "", "text"),
        "click": (Kind.CLICK, Risk.LOW, "selector", ""), "dblclick": (Kind.CLICK, Risk.LOW, "selector", ""), "tap": (Kind.CLICK, Risk.LOW, "selector", ""), "check": (Kind.CLICK, Risk.LOW, "selector", ""), "uncheck": (Kind.CLICK, Risk.LOW, "selector", ""),
        "selectOption": (Kind.SELECT, Risk.LOW, "selector", "value"), "evaluate": (Kind.EVALUATE, Risk.MEDIUM, "", "expression"), "evaluateAll": (Kind.EVALUATE, Risk.MEDIUM, "", "expression"), "evalOnSelector": (Kind.EVALUATE, Risk.MEDIUM, "selector", "expression"), "addInitScript": (Kind.EVALUATE, Risk.MEDIUM, "", "script"), "addScriptTag": (Kind.EVALUATE, Risk.MEDIUM, "url", "content"),
        "cookies": (Kind.READ_COOKIES, Risk.HIGH, "", ""), "storageState": (Kind.READ_STORAGE, Risk.HIGH, "", ""), "addCookies": (Kind.WRITE_COOKIES, Risk.MEDIUM, "", ""), "clearCookies": (Kind.WRITE_COOKIES, Risk.MEDIUM, "", ""), "screenshot": (Kind.SCREENSHOT, Risk.MEDIUM, "path", ""), "pdf": (Kind.EXPORT, Risk.MEDIUM, "path", ""),
        "content": (Kind.READ_PAGE, Risk.MEDIUM, "", ""), "innerText": (Kind.READ_PAGE, Risk.MEDIUM, "selector", ""), "innerHTML": (Kind.READ_PAGE, Risk.MEDIUM, "selector", ""), "textContent": (Kind.READ_PAGE, Risk.MEDIUM, "selector", ""), "inputValue": (Kind.READ_PAGE, Risk.MEDIUM, "selector", ""), "ariaSnapshot": (Kind.READ_PAGE, Risk.MEDIUM, "", ""), "accessibility": (Kind.READ_PAGE, Risk.MEDIUM, "", ""),
        "setInputFiles": (Kind.UPLOAD, Risk.HIGH, "selector", "files"), "newCDPSession": (Kind.ATTACH, Risk.MEDIUM, "", ""), "route": (Kind.INTERCEPT, Risk.MEDIUM, "url", ""), "routeFromHAR": (Kind.INTERCEPT, Risk.MEDIUM, "har", ""), "exposeFunction": (Kind.OTHER, Risk.LOW, "name", ""), "exposeBinding": (Kind.OTHER, Risk.LOW, "name", ""), "grantPermissions": (Kind.PERMISSION, Risk.HIGH, "", "permissions"), "setExtraHTTPHeaders": (Kind.INTERCEPT, Risk.MEDIUM, "", ""), "request": (Kind.NETWORK, Risk.LOW, "url", "method"), "fetch": (Kind.NETWORK, Risk.LOW, "url", "method"), "launch": (Kind.LIFECYCLE, Risk.INFO, "", ""), "launchPersistentContext": (Kind.LIFECYCLE, Risk.INFO, "", ""), "newContext": (Kind.LIFECYCLE, Risk.INFO, "", ""), "newPage": (Kind.LIFECYCLE, Risk.INFO, "", ""), "close": (Kind.LIFECYCLE, Risk.INFO, "", "")}
    if name not in rules:
        if not include_other: return None
        kind, risk, tkey, dkey = Kind.OTHER, Risk.INFO, "", ""
    else: kind, risk, tkey, dkey = rules[name]
    target = params.get(tkey, "") if tkey else ""
    detail = params.get(dkey, "") if dkey else ""
    if isinstance(target, (dict, list)): target = str(target)
    if isinstance(detail, (dict, list)): detail = str(detail)
    if kind == Kind.EVALUATE:
        raw_expression = detail
        target = redact_text(str(target), redact)
        detail = redact_script(detail, redact)
    elif name == "press":
        target = redact_text(str(target), redact)
        detail = redact_key(detail, redact)
    elif name in ("fill", "type", "insertText") and detail:
        # A typed value is credential-shaped by default: the selector may be
        # unlabelled, so the value is never kept verbatim.
        detail = redact_typed(str(detail), str(target), redact) if redact else sanitize_text(str(detail))
    elif name == "setExtraHTTPHeaders":
        headers = params.get("headers", {})
        detail = "header_names=" + ",".join(sorted(str(key) for key in headers)) if isinstance(headers, dict) else ""
    elif redact and target and tkey == "url":
        target, detail = redact_url(str(target)), redact_text(str(detail))
    elif redact: target, detail = redact_text(str(target)), redact_text(str(detail))
    if name in ("screenshot", "pdf"):
        target = redact_path(params.get("path", target), redact)
    elif name == "setInputFiles":
        detail = redact_path(params.get("files", detail), redact)
    elif name == "routeFromHAR":
        target = redact_path(params.get("har", target), redact)
    if name in ("click", "dblclick", "tap"):
        coords = [f"{k}={params[k]}" for k in ("x", "y") if k in params]
        if coords: target = ",".join(coords)
    action = Action("playwright", "call", api, kind, sanitize_text(str(target)), sanitize_text(str(detail)), risk, session=str(obj.get("guid", "")), message_id=obj.get("id"), confidence=1.0 if name in rules else .6)
    if kind == Kind.TYPE: action.add_flag("text_input", Risk.MEDIUM)
    if kind == Kind.EVALUATE: cdp.add_sensitive_js_flags(action, raw_expression)
    if name in ("exposeFunction", "exposeBinding"):  action.add_flag("binding")
    if name == "setInputFiles": action.add_flag("file_upload", Risk.HIGH)
    return _metadata(action, obj, meta, redact)

def _metadata(action: Action, obj: dict, meta: dict, redact: bool) -> Action:
    wt = meta.get("wallTime")
    if isinstance(wt, (int, float)) and 1e12 < wt < 4e12: action.timestamp_ms = int(wt)
    loc = meta.get("location")
    if isinstance(loc, dict):
        file, line = loc.get("file"), loc.get("line")
        if file is not None:
            safe_file = redact_path(file, enabled=redact)
            action.source = sanitize_text(f"{safe_file}:{line}" if line is not None else safe_file)
    if isinstance(obj.get("id"), int): action.message_id = obj["id"]
    return action
