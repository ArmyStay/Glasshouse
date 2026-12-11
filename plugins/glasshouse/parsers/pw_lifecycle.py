"""Playwright wire lifecycle evidence; incomplete or conflicting trees stay unresolved."""
import re
from .model import Action, Kind, Risk

NAME = 'playwright_lifecycle'
ANCHOR = re.compile(rb'"method"\s*:\s*"__(?:create|adopt|dispose)__"')
LEVELS = 0


def parse(obj, **_kwargs):
    if not isinstance(obj, dict) or obj.get('method') not in ('__create__', '__adopt__', '__dispose__'):
        return None
    parent, params = obj.get('guid'), obj.get('params')
    if not isinstance(parent, str) or not isinstance(params, dict):
        return None
    method = obj['method']
    child = params.get('guid', '') if method != '__dispose__' else parent
    typ = params.get('type', '') if method == '__create__' else ''
    if not isinstance(child, str) or not child or not isinstance(typ, str):
        return None
    return Action('playwright_lifecycle', 'event', method, Kind.LIFECYCLE,
                  target=child, detail=typ, session=parent, risk=Risk.INFO,
                  flags=['unordered_lifecycle_evidence'], confidence=0.6)


def context_groups(records):
    """Return (pid, GUID)->context from unambiguous recovered create edges.

    Dumps contain stale copies and no ordering for lifecycle messages: a
    conflicting parent or adoption invalidates that child and descendants.
    Disposal does not establish when a call occurred and is not used as a clock.
    """
    edges, types, ambiguous = {}, {}, set()
    for record in records:
        a = record.action
        if a.framework != 'playwright_lifecycle':
            continue
        key = (record.pid, a.target)
        if a.method == '__adopt__':
            ambiguous.add(key)
        elif a.method == '__create__':
            value = (a.session, a.detail)
            if key in edges and edges[key] != value:
                ambiguous.add(key)
            edges[key] = value
            types[key] = a.detail
    result = {}
    for pid, guid in edges:
        key = (pid, guid)
        visited = set()
        while key not in visited and key not in ambiguous:
            visited.add(key)
            if types.get(key) == 'BrowserContext':
                for node in visited:
                    result[node] = key[1]
                break
            parent = edges.get(key)
            if not parent:
                break
            key = (pid, parent[0])
    return result
