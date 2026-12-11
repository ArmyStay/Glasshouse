"""Validate and normalize Chrome DevTools Protocol messages."""
from __future__ import annotations
import json
import re
from typing import Any, Dict, Optional, Tuple
from . import anchors
from .cdp_protocol import COMMANDS, DEPRECATED, EVENTS, EXPERIMENTAL, KNOWN_METHODS
from .model import Action, Kind, Risk
from .redact import redact_text, redact_typed, redact_url, sanitize_text, redact_script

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
_add("Storage.clearDataForOrigin Storage.clearDataForStorageKey Storage.clearCookies Storage.deleteStorageBucket DOMStorage.clear IndexedDB.deleteDatabase CacheStorage.deleteCache CacheStorage.deleteEntry", Kind.WRITE_STORAGE, Risk.MEDIUM, flags=("data_clear", "anti_forensics"))
_add("DOM.setFileInputFiles", Kind.UPLOAD, Risk.HIGH, "files", "", ("file_upload",))
_add("Extensions.loadUnpacked", Kind.OTHER, Risk.MEDIUM, "", "path", ("extension_load",))
_add("Target.closeTarget Browser.close", Kind.LIFECYCLE, Risk.LOW, "", "", ("target_close",))
_add("DOMStorage.getDOMStorageItems IndexedDB.requestData CacheStorage.requestEntries CacheStorage.requestCachedResponse HeapProfiler.takeHeapSnapshot HeapProfiler.getSamplingProfile Storage.getUsageAndQuota", Kind.READ_STORAGE, Risk.HIGH)
_add("Accessibility.getFullAXTree Accessibility.getPartialAXTree Accessibility.queryAXTree Accessibility.getRootAXNode DOM.getDocument DOM.getOuterHTML DOM.getFlattenedDocument DOM.getDetachedDomNodes DOMSnapshot.captureSnapshot DOMSnapshot.getSnapshot Page.getResourceContent Network.getResponseBody Network.getRequestPostData FileSystem.getDirectory IO.read", Kind.READ_PAGE, Risk.MEDIUM)
_add("Page.captureScreenshot Page.startScreencast", Kind.SCREENSHOT, Risk.MEDIUM)
_add("Page.printToPDF", Kind.EXPORT, Risk.MEDIUM)
_add("Browser.setDownloadBehavior Page.setDownloadBehavior Browser.downloadWillBegin", Kind.DOWNLOAD, Risk.MEDIUM)
_add("Target.attachToTarget Target.attachToBrowserTarget Target.attachedToTarget", Kind.ATTACH, Risk.MEDIUM, flags=("debugger_attach",))
_add("Target.setAutoAttach Target.setDiscoverTargets", Kind.ATTACH, Risk.LOW)
_add("Target.createTarget", Kind.NEW_TARGET)
_add("Network.requestWillBeSent Network.responseReceived Network.requestWillBeSentExtraInfo Network.responseReceivedExtraInfo", Kind.NETWORK, Risk.MEDIUM)
_add("Network.setExtraHTTPHeaders Fetch.enable Fetch.requestPaused Fetch.fulfillRequest Fetch.continueRequest Fetch.failRequest", Kind.INTERCEPT, Risk.MEDIUM)
_add("Browser.grantPermissions Browser.setPermission", Kind.PERMISSION, Risk.HIGH)
_add("Security.setIgnoreCertificateErrors Security.disable Page.setBypassCSP", Kind.SECURITY, Risk.HIGH, flags=("security_override",))
_add("Emulation.setUserAgentOverride", Kind.OTHER, Risk.LOW, flags=("ua_spoof",))
_add("Page.enable Runtime.enable Network.enable Target.detachedFromTarget Inspector.enable Browser.getVersion", Kind.LIFECYCLE, Risk.INFO)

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
    if not isinstance(method, str) or method not in KNOWN_METHODS: return False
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


def _classify_by_name(method: str) -> Tuple[Kind, Risk, Tuple[str, ...]]:
    """Rough classification for official methods outside the risk table.

    Name-based heuristics only.  Every action classified this way carries the
    ``heuristic_classification`` flag and reduced confidence, so the guess is
    visible instead of a silently dropped or blank classification.
    """
    domain, name = method.split(".", 1)
    name, domain, both = name.lower(), domain.lower(), method.lower()
    if "cookie" in name:
        if name.startswith(("get", "request", "collect", "read")):
            return Kind.READ_COOKIES, Risk.HIGH, ("cookie_read",)
        return Kind.WRITE_COOKIES, Risk.MEDIUM, ()
    if domain in ("webauthn", "fedcm"):
        return Kind.SECURITY, Risk.MEDIUM, ("authentication_protocol",)
    if "evaluate" in name or "callfunctionon" in name or "compilescript" in name or "scriptsource" in name:
        return Kind.EVALUATE, Risk.MEDIUM, ("js_eval",)
    if "screenshot" in name or "screencast" in name:
        return Kind.SCREENSHOT, Risk.MEDIUM, ()
    if "navigate" in name or "goto" in name or "reload" in name or "historyentry" in name:
        return Kind.NAVIGATE, Risk.LOW, ()
    if "storage" in both or "indexeddb" in both or "cache" in domain or "heap" in domain:
        if name.startswith(("get", "request", "read", "query", "take", "track", "list")):
            return Kind.READ_STORAGE, Risk.HIGH, ()
        if name.startswith(("clear", "delete", "reset", "remove", "untrack", "drop")):
            return Kind.WRITE_STORAGE, Risk.MEDIUM, ("data_clear", "anti_forensics")
    if "setfileinputfiles" in name or "upload" in name:
        return Kind.UPLOAD, Risk.HIGH, ("file_upload",)
    if "inserttext" in name or "dispatchkey" in name or "composition" in name or ("type" in name and domain == "input"):
        return Kind.TYPE, Risk.MEDIUM, ("text_input",)
    if "dispatchmouse" in name or "dispatchtouch" in name or "click" in name:
        return Kind.CLICK, Risk.LOW, ()
    if "axtree" in name or "outerhtml" in name or "innerhtml" in name or "responsebody" in name or "resourcecontent" in name or "getdocument" in name or "snapshot" in name:
        return Kind.READ_PAGE, Risk.MEDIUM, ()
    if "pdf" in name or "print" in name:
        return Kind.EXPORT, Risk.MEDIUM, ()
    if "download" in name:
        return Kind.DOWNLOAD, Risk.MEDIUM, ()
    if "attach" in name:
        return Kind.ATTACH, Risk.MEDIUM, ("debugger_attach",)
    if "createtarget" in name or "newtarget" in name or name.startswith("new"):
        return Kind.NEW_TARGET, Risk.INFO, ()
    if "permission" in name:
        return Kind.PERMISSION, Risk.HIGH, ()
    if "intercept" in name or "fulfill" in name or "requestpaused" in name:
        return Kind.INTERCEPT, Risk.MEDIUM, ()
    if "useragent" in name:
        return Kind.OTHER, Risk.LOW, ("ua_spoof",)
    return Kind.OTHER, Risk.INFO, ()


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
    kind, risk, targ_key, detail_key, flags = _RULES.get(method, (None, None, "", "", ()))
    if kind is None:
        # Official method outside the risk table: classify heuristically and
        # say so, rather than dropping it or pretending certainty.
        kind, risk, extra = _classify_by_name(method)
        targ_key = "url" if kind is Kind.NAVIGATE else ("expression" if kind is Kind.EVALUATE else "")
        detail_key = "expression" if kind is Kind.EVALUATE else ""
        flags = ("heuristic_classification",) + tuple(extra)
    if method in ("Input.dispatchMouseEvent", "Input.dispatchTouchEvent"):
        # A pointer move is not a click; only press/release-like events stay CLICK.
        if str(params.get("type", "")) in ("mouseMoved", "mouseWheel", "touchMove", "touchCancel"):
            kind, risk = Kind.OTHER, Risk.INFO
    target, detail = "", ""
    if method in ("Network.requestWillBeSent", "Network.responseReceived"):
        # Hostile or corrupt memory: these fields are not always objects.
        req = params.get("request")
        resp = params.get("response")
        req = req if isinstance(req, dict) else {}
        resp = resp if isinstance(resp, dict) else {}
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
        hdr = params.get("headers")
        hdr = hdr if isinstance(hdr, dict) else {}
        detail = "headers=" + ",".join(sorted(str(x) for x in hdr))
    else:
        value = params.get(targ_key, "") if targ_key else ""
        if targ_key == "url": target = redact_url(str(value)) if redact else str(value)
        elif value != "": target = redact_script(value, redact) if kind == Kind.EVALUATE else redact_text(str(value), redact)
        val = params.get(detail_key, "") if detail_key else ""
        if detail_key == "text": detail = (f"[REDACTED:typed-input len={len(str(val))}]" if redact and val else str(val))
        elif kind == Kind.EVALUATE:
            detail = redact_script(val, redact)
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
    if not isinstance(obj, dict) or "method" in obj or obj.get("type") in ("success", "error", "event"):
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
