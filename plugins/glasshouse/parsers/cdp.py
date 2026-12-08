"""Validate and normalize Chrome DevTools Protocol messages."""
from __future__ import annotations
import json
import re
from typing import Any, Dict, Optional, Tuple
from . import anchors
from .model import Action, Kind, Risk
from .redact import redact_text, redact_typed, redact_url, sanitize_text

DOMAINS = frozenset("Accessibility Animation Audits Autofill BackgroundService Browser CSS CacheStorage Cast CompilationCache Console DOM DOMDebugger DOMSnapshot DOMStorage DeviceAccess DeviceOrientation Emulation EventBreakpoints FedCm Fetch FileSystem HeadlessExperimental HeapProfiler IO IndexedDB Input Inspector LayerTree Log Media Memory Network Overlay PWA Page Performance PerformanceTimeline Preload Profiler Runtime Schema Security ServiceWorker Storage SystemInfo Target Tethering Tracing WebAudio WebAuthn WebDriver Debugger Extensions".split())

# method -> (kind, risk, parameter selected as target, selected as detail, flags)
_RULES: Dict[str, Tuple[Kind, Risk, str, str, Tuple[str, ...]]] = {}
def _add(methods, kind, risk=Risk.LOW, target="", detail="", flags=()):
    for method in methods.split(): _RULES[method] = (kind, risk, target, detail, tuple(flags))
_add("Page.navigate Page.reload Page.navigateToHistoryEntry Page.frameNavigated Page.frameRequestedNavigation", Kind.NAVIGATE, target="url", detail="entryId")
_add("Input.dispatchMouseEvent Input.dispatchTouchEvent", Kind.CLICK, Risk.LOW, "x", "type")
_add("Input.dispatchKeyEvent Input.insertText Input.imeSetComposition", Kind.TYPE, Risk.MEDIUM, "", "text", ("text_input",))
_add("Runtime.evaluate Runtime.compileScript Debugger.evaluateOnCallFrame", Kind.EVALUATE, Risk.MEDIUM, "", "expression", ("js_eval",))
_add("Runtime.callFunctionOn", Kind.EVALUATE, Risk.MEDIUM, "", "functionDeclaration", ("js_eval",))
_add("Debugger.setScriptSource", Kind.EVALUATE, Risk.HIGH, "", "scriptSource", ("js_eval",))
_add("Page.addScriptToEvaluateOnNewDocument", Kind.EVALUATE, Risk.MEDIUM, "", "source", ("script_injection",))
_add("Storage.getCookies Network.getCookies Network.getAllCookies", Kind.READ_COOKIES, Risk.HIGH, flags=("cookie_read",))
_add("Network.setCookie Network.setCookies Storage.setCookies Network.deleteCookies", Kind.WRITE_COOKIES, Risk.MEDIUM)
_add("Network.clearBrowserCookies Network.clearBrowserCache", Kind.WRITE_COOKIES, Risk.MEDIUM, flags=("data_clear", "anti_forensics"))
_add("Storage.clearDataForOrigin DOMStorage.clear IndexedDB.deleteDatabase CacheStorage.deleteCache", Kind.WRITE_STORAGE, Risk.MEDIUM, flags=("data_clear", "anti_forensics"))
_add("DOM.setFileInputFiles", Kind.UPLOAD, Risk.HIGH, "files", "", ("file_upload",))
_add("Extensions.loadUnpacked", Kind.OTHER, Risk.MEDIUM, "", "path", ("extension_load",))
_add("Target.closeTarget Browser.close", Kind.LIFECYCLE, Risk.LOW, "", "", ("target_close",))
_add("Storage.getStorageForOrigin DOMStorage.getDOMStorageItems IndexedDB.requestData CacheStorage.requestEntries Autofill.getCreditCards Autofill.getAddresses HeapProfiler.takeHeapSnapshot", Kind.READ_STORAGE, Risk.HIGH)
_add("Accessibility.getFullAXTree Accessibility.getPartialAXTree Accessibility.queryAXTree DOM.getDocument DOM.getOuterHTML DOM.getInnerHTML DOMSnapshot.captureSnapshot Page.getResourceContent Network.getResponseBody Network.getRequestPostData FileSystem.openFile FileSystem.getDirectoryEntries", Kind.READ_PAGE, Risk.MEDIUM)
_add("Page.captureScreenshot Page.startScreencast", Kind.SCREENSHOT, Risk.MEDIUM)
_add("Page.printToPDF", Kind.EXPORT, Risk.MEDIUM)
_add("Browser.setDownloadBehavior Page.setDownloadBehavior Browser.downloadWillBegin", Kind.DOWNLOAD, Risk.MEDIUM)
_add("Target.attachToTarget Target.attachToBrowserTarget Target.attachedToTarget", Kind.ATTACH, Risk.MEDIUM, flags=("debugger_attach",))
_add("Target.setAutoAttach Target.setDiscoverTargets", Kind.ATTACH, Risk.LOW)
_add("Target.createTarget", Kind.NEW_TARGET)
_add("Network.requestWillBeSent Network.responseReceived Network.requestWillBeSentExtraInfo Network.responseReceivedExtraInfo", Kind.NETWORK, Risk.MEDIUM)
_add("Network.setExtraHTTPHeaders Fetch.enable Fetch.requestPaused Fetch.fulfillRequest Network.setRequestInterception", Kind.INTERCEPT, Risk.MEDIUM)
_add("Browser.grantPermissions Browser.setPermission", Kind.PERMISSION, Risk.HIGH)
_add("Security.setIgnoreCertificateErrors Security.disable Page.setBypassCSP", Kind.SECURITY, Risk.HIGH, flags=("security_override",))
_add("Emulation.setUserAgentOverride", Kind.OTHER, Risk.LOW, flags=("ua_spoof",))
_add("Browser.enable Page.enable Runtime.enable Network.enable Target.detachedFromTarget Inspector.enable", Kind.LIFECYCLE, Risk.INFO)

ANCHOR = re.compile(rb'"method"\s*:\s*"[A-Z][A-Za-z]{1,30}\.[a-z][A-Za-z0-9]{1,40}"')
#: Escape-tolerant form: unicode-escaped keys/values and messages smuggled
#: inside another JSON string ("Target.sendMessageToTarget" payloads), where
#: quotes appear as \\".  Run only near escape markers (see anchors module).
ANCHOR_EVADED = re.compile(
    (
        anchors.json_string("method") + r"\s*:\s*"
        + anchors.json_quote()
        + anchors.escaped_class("[A-Z]")
        + anchors.escaped_class("[A-Za-z]") + "{1,30}"
        + anchors.escaped_class(r"\.")
        + anchors.escaped_class("[a-z]")
        + anchors.escaped_class("[A-Za-z0-9]") + "{1,40}"
        + anchors.json_quote()
    ).encode("ascii")
)
LEVELS = 0

def valid_message(obj: Any) -> bool:
    if not isinstance(obj, dict): return False
    method = obj.get("method")
    if not isinstance(method, str) or "." not in method: return False
    domain, name = method.split(".", 1)
    if domain not in DOMAINS or not re.fullmatch(r"[a-z][A-Za-z0-9]{1,40}", name): return False
    if "params" in obj and not isinstance(obj["params"], dict): return False
    if "sessionId" in obj and not isinstance(obj["sessionId"], str): return False
    if "id" in obj:
        return isinstance(obj["id"], int) and not isinstance(obj["id"], bool) and "result" not in obj and "error" not in obj
    # CDP event params may be omitted or an empty object when the event has no
    # payload fields. The surrounding JSON framing and method domain still
    # need to validate; requiring non-empty params caused valid misses.
    return "params" not in obj or isinstance(obj.get("params"), dict)

def add_sensitive_js_flags(action: Action, expression: Any) -> Action:
    """Mark common sensitive browser APIs mentioned in recovered JavaScript."""
    exp = str(expression).lower()
    for token, flag in (("document.cookie", "cookie_access"), ("localstorage", "storage_access"), ("sessionstorage", "storage_access"), ("indexeddb", "storage_access"), ("fetch(", "network_access"), ("xmlhttprequest", "network_access"), ("sendbeacon", "network_access"), ("websocket", "network_access"), ("navigator.credentials", "credential_access")):
        if token in exp:
            action.add_flag(flag, Risk.HIGH)
    return action


def parse(obj: Any, redact: bool = True, include_events: bool = True, include_other: bool = True) -> Optional[Action]:
    if not valid_message(obj): return None
    method = obj["method"]
    is_command = "id" in obj
    if not is_command and not include_events: return None
    params = obj.get("params", {})
    # The real payload of Target.sendMessageToTarget is an escaped JSON
    # message inside params.message; report the wrapped command, not the
    # transport wrapper, with an explicit flag.
    if method == "Target.sendMessageToTarget" and isinstance(params.get("message"), str):
        try:
            inner = json.loads(params["message"])
        except (ValueError, RecursionError):
            inner = None
        if isinstance(inner, dict) and isinstance(inner.get("method"), str):
            if not isinstance(inner.get("sessionId"), str) or not inner["sessionId"]:
                inner["sessionId"] = str(params.get("sessionId", obj.get("sessionId", "")) or "")
            action = parse(inner, redact=redact, include_events=include_events, include_other=include_other)
            if action is not None:
                action.add_flag("wrapped_message")
                return action
    kind, risk, targ_key, detail_key, flags = _RULES.get(method, (Kind.OTHER, Risk.INFO, "", "", ()))
    if method in ("Input.dispatchMouseEvent", "Input.dispatchTouchEvent"):
        # A pointer move is not a click; only press/release-like events stay CLICK.
        if str(params.get("type", "")) in ("mouseMoved", "mouseWheel", "touchMove", "touchCancel"):
            kind, risk = Kind.OTHER, Risk.INFO
    target, detail = "", ""
    if method in ("Network.requestWillBeSent", "Network.responseReceived"):
        req = params.get("request", {})
        resp = params.get("response", {})
        url = req.get("url") or resp.get("url") or ""
        target = redact_url(url) if redact else str(url)
        detail = str(req.get("method") or ("status=" + str(resp.get("status")) if resp else ""))
    elif method in ("Page.frameNavigated", "Page.frameRequestedNavigation"):
        frame = params.get("frame", {})
        url = (frame.get("url", "") if isinstance(frame, dict) else "") or params.get("url", "")
        target = redact_url(str(url)) if redact else str(url)
        detail = str(frame.get("name", "")) if isinstance(frame, dict) else str(params.get("reason", ""))
    elif method == "Target.attachedToTarget":
        info = params.get("targetInfo", {})
        if isinstance(info, dict):
            target = redact_url(str(info.get("url", ""))) if redact else str(info.get("url", ""))
            detail = str(info.get("type", ""))
    elif method == "Network.setExtraHTTPHeaders":
        headers = params.get("headers", {})
        if isinstance(headers, dict):
            detail = "header_names=" + ",".join(sorted(str(key) for key in headers))
    elif method in ("Input.dispatchKeyEvent", "Input.insertText", "Input.imeSetComposition"):
        # CDP key events can contain each typed character, and unlike a
        # Playwright fill call they carry no reliable selector to assess.
        typed = params.get("text", params.get("unmodifiedText", ""))
        detail = f"[REDACTED:typed-input len={len(str(typed))}]" if redact and typed else str(typed)
    elif method.endswith("ExtraInfo"):
        hdr = params.get("headers", {})
        detail = "headers=" + ",".join(sorted(str(x) for x in hdr))
    else:
        value = params.get(targ_key, "") if targ_key else ""
        if targ_key == "url": target = redact_url(str(value)) if redact else str(value)
        elif value != "": target = redact_text(str(value)) if redact else str(value)
        val = params.get(detail_key, "") if detail_key else ""
        if detail_key == "text": detail = (f"[REDACTED:typed-input len={len(str(val))}]" if redact and val else str(val))
        elif detail_key in ("expression", "source"):
            detail = redact_text(str(val)) if redact else str(val)
        else: detail = redact_text(str(val)) if redact else str(val)
        if method in ("Input.dispatchMouseEvent", "Input.dispatchTouchEvent"):
            target = ",".join(f"{k}={params[k]}" for k in ("x", "y", "button", "clickCount") if k in params)
            detail = str(params.get("type", ""))
    if kind == Kind.OTHER and not include_other: return None
    action = Action("cdp", "command" if is_command else "event", method, kind, sanitize_text(target), sanitize_text(detail), risk,
                    list(flags), session=obj.get("sessionId", ""), message_id=obj.get("id"), confidence=1.0 if method in _RULES else .6)
    if "file:" in target.lower(): action.add_flag("file_url", Risk.MEDIUM)
    if kind == Kind.EVALUATE:
        expression = params.get("expression", params.get("functionDeclaration", params.get("scriptSource", params.get("source", ""))))
        add_sensitive_js_flags(action, expression)
    wall_time = params.get("wallTime")
    if isinstance(wall_time, (int, float)) and 1_000_000_000 < wall_time < 4_000_000_000:
        action.timestamp_ms = int(wall_time * 1000)
    return action


#: CDP responses carry no "method": {"id":N,"result":...} or {"id":N,"error":...}.
#: They exist to pair outcomes with commands by (sessionId, id); without them a
#: denied Storage.getCookies is indistinguishable from a successful read.
RESPONSE_ANCHOR = re.compile(rb'"id"\s*:\s*-?\d{1,10}\s*,\s*"(?:result|error)"')


def parse_response(obj: Any, redact: bool = True, **_ignored) -> Optional[Action]:
    """Normalise a recovered CDP response for (sessionId, id) pairing."""
    if not isinstance(obj, dict) or "method" in obj:
        return None
    message_id = obj.get("id")
    if not isinstance(message_id, int) or isinstance(message_id, bool):
        return None
    if "error" in obj:
        outcome, method = "error", "CDP.error"
    elif "result" in obj:
        outcome, method = "result", "CDP.response"
    else:
        return None
    session = obj.get("sessionId") if isinstance(obj.get("sessionId"), str) else ""
    return Action("cdp", "response", method, Kind.OTHER, risk=Risk.INFO,
                  session=session, message_id=message_id, outcome=outcome, confidence=1.0)


#: Scanner-facing view of the response parser (see scan.MemoryScanner).
class _ResponseParser:
    NAME = "cdp_response"
    ANCHOR = RESPONSE_ANCHOR
    LEVELS = 0
    parse = staticmethod(parse_response)


responses = _ResponseParser()
