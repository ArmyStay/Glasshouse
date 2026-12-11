"""Carve W3C WebDriver BiDi command/event shapes as uncorroborated leads."""
import re
from .bidi_protocol import COMMANDS, EVENTS
from .model import Action, Kind, Risk
from .redact import redact_script, redact_url, sanitize_text

NAME = 'bidi'
ANCHOR = re.compile(rb'(?:"method"\s*:\s*"[a-z][A-Za-z]+\.[a-z][A-Za-z0-9]+"|"type"\s*:\s*"(?:success|error)")')
LEVELS = 0

_RULES = {
    'browsingContext.navigate': (Kind.NAVIGATE, Risk.LOW),
    'browsingContext.navigationStarted': (Kind.NAVIGATE, Risk.LOW),
    'browsingContext.captureScreenshot': (Kind.SCREENSHOT, Risk.MEDIUM),
    'browsingContext.print': (Kind.EXPORT, Risk.MEDIUM),
    'storage.getCookies': (Kind.READ_COOKIES, Risk.HIGH),
    'storage.setCookie': (Kind.WRITE_COOKIES, Risk.MEDIUM),
    'storage.deleteCookies': (Kind.WRITE_COOKIES, Risk.MEDIUM),
    'script.evaluate': (Kind.EVALUATE, Risk.MEDIUM),
    'script.callFunction': (Kind.EVALUATE, Risk.MEDIUM),
    'input.performActions': (Kind.TYPE, Risk.MEDIUM),
    'input.setFiles': (Kind.UPLOAD, Risk.HIGH),
    'network.beforeRequestSent': (Kind.NETWORK, Risk.MEDIUM),
}


def parse(obj, redact=True, **_kwargs):
    if not isinstance(obj, dict):
        return None
    method, params, typ, mid = obj.get('method'), obj.get('params'), obj.get('type'), obj.get('id')
    if typ in ('success', 'error') and isinstance(mid, int) and not isinstance(mid, bool) and method is None:
        if (typ == 'success' and 'result' not in obj) or (typ == 'error' and not isinstance(obj.get('error'), str)):
            return None
        return Action('bidi', 'response', 'BiDi.' + typ, Kind.OTHER,
                      message_id=mid, outcome='result' if typ == 'success' else 'error',
                      flags=['response_transport_unverified'], confidence=0.6)
    if not isinstance(params, dict):
        return None
    if typ == 'event' and method in EVENTS and mid is None:
        direction = 'event'
    elif typ is None and method in COMMANDS and isinstance(mid, int) and not isinstance(mid, bool):
        direction = 'command'
    else:
        return None
    kind, risk = _RULES.get(method, (Kind.OTHER, Risk.INFO))
    url = params.get('url', '')
    if method == 'network.beforeRequestSent' and isinstance(params.get('request'), dict):
        url = params['request'].get('url', '')
    target = redact_url(str(url), redact) if url else ''
    detail = ''
    if kind == Kind.EVALUATE:
        detail = redact_script(params.get('expression', params.get('functionDeclaration', '')), redact)
    elif kind == Kind.TYPE:
        detail = '[REDACTED:input actions]' if redact else sanitize_text(str(params.get('actions', '')))
    elif kind == Kind.UPLOAD:
        detail = '[REDACTED:files]' if redact else sanitize_text(str(params.get('files', '')))
    session = params.get('context', '')
    if not isinstance(session, str):
        session = ''
    return Action('bidi', direction, method, kind, target, detail, risk,
                  flags=['unverified_protocol_shape'], session=session,
                  message_id=mid if direction == 'command' else None, confidence=0.6)
