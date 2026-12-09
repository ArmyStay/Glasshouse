"""Resolve browser debug transports from kernel handle evidence.

Netscan proves "a loopback listener exists".  The kernel handle table proves
"process 4412 holds handle 0x1c to the browser's debug pipe": a handle entry
points at a kernel object, and two processes holding handles to the same
object (or to the same named pipe) are two ends of one transport.  This works
even when the pipe is anonymous and unnamed — ``--remote-debugging-pipe``
passes inherited pipe handles whose ``_FILE_OBJECT`` bodies are shared.

Matching is pure so it can be tested without an image; the kernel extraction
(live in ``controlplane``) supplies :class:`HandleRef` rows from
``windows.handles``-style handle tables.

Reporting policy (learned from false positives on clean Chrome):
* Debug-name hints match **whole name segments** (``chrome.devtools.0``
  matches ``devtools``; ``x_aBcDpq`` does not match ``cdp``).
* Browser-internal IPC is skipped: pipes with a ``mojo`` or ``crashpad``
  segment never match — the browser and its renderers share those.
* A shared pipe is only reported when **both sides exist**: at least one
  browser process and at least one non-browser process.  Browser-to-browser
  sharing (renderers) is not a transport story.
* A claim stronger than "candidate" needs the browser command line to carry
  ``--remote-debugging-pipe`` or a debug-hinted pipe name.  Without either,
  a *named* cross-role pipe is a candidate only, and an *unnamed* shared
  object is suppressed entirely: inherited stdio handles look exactly like
  that and are not a debug transport.
* Socket-to-port mapping needs AFD internals and is *not* attempted; TCP
  transports remain netscan's evidence.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple


@dataclass(frozen=True)
class HandleRef:
    """One handle-table entry: who holds which kernel object."""

    pid: int
    handle: int
    object_address: int
    type_name: str
    object_name: str = ""


#: Name hints for agent/attacker debug-pipe transports (whole segments).
DEBUG_PIPE_HINTS = ("devtools", "playwright", "chromedevtools", "cdp", "debugpipe", "debug.pipe", "chrome.debug",
                    "juggler", "marionette", "geckodriver")

#: Browser-internal IPC pipe segments: shared by every Chrome family, never a
#: controller transport.
_SKIP_PIPE_SEGMENTS = ("mojo", "crashpad")

_SEGMENT_RE = re.compile(r"[^a-z0-9]+")


@dataclass(frozen=True)
class TransportMatch:
    """One resolved transport or debug-pipe handle."""

    kind: str                 # "shared_file_object" | "shared_pipe_name" | "debug_pipe"
    detail: str
    refs: Tuple[HandleRef, ...]
    confidence: float
    flags: Tuple[str, ...]


def _segments(name: str) -> Tuple[str, ...]:
    return tuple(part for part in _SEGMENT_RE.split((name or "").lower()) if part)


def is_pipe(ref: HandleRef) -> bool:
    lowered = (ref.object_name or "").lower()
    return "namedpipe" in lowered or "\\pipe\\" in lowered


def is_pipe_like(ref: HandleRef) -> bool:
    """Named pipes plus anonymous (unnamed) file objects: inherited pipe handles."""
    return ref.type_name == "File" and (is_pipe(ref) or not ref.object_name)


def is_skipped_pipe(ref: HandleRef) -> bool:
    """Browser-internal IPC (mojo.*, crashpad_*): shared by browsers, not evidence."""
    segments = _segments(ref.object_name)
    return any(segment in _SKIP_PIPE_SEGMENTS for segment in segments)


def _hint_segments(name: str) -> bool:
    """True when a debug hint appears as whole contiguous segments of the name."""
    segments = _segments(name)
    for hint in DEBUG_PIPE_HINTS:
        want = _segments(hint)
        for index in range(len(segments) - len(want) + 1):
            if segments[index:index + len(want)] == want:
                return True
    return False


def classify_handle(ref: HandleRef) -> str:
    """Return 'debug_pipe' for a file handle to a debug-shaped named pipe."""
    if ref.type_name != "File" or not ref.object_name:
        return ""
    if is_skipped_pipe(ref):
        return ""
    if is_pipe(ref) and _hint_segments(ref.object_name):
        return "debug_pipe"
    return ""


def _display(ref: HandleRef) -> str:
    return f"PID {ref.pid} handle {ref.handle:#x}"


def match_transports(holds_by_pid: Dict[int, Sequence[HandleRef]],
                     browser_pids: Iterable[int],
                     process_names: Optional[Dict[int, str]] = None,
                     debug_pipe_pids: Optional[Set[int]] = None) -> List[TransportMatch]:
    """Match handle rows into debug-transport evidence (see module policy).

    * ``shared_file_object`` — two processes hold handles whose entries point
      at the same pipe ``_FILE_OBJECT`` body (anonymous/inherited pipes
      included).
    * ``shared_pipe_name`` — two processes open the same named pipe (two
      opens, distinct bodies).
    * ``debug_pipe`` — one process holds a handle to a debug-shaped named
      pipe, peer not recovered.
    """
    names = process_names or {}
    browsers = set(browser_pids)
    pipe_transport = set(debug_pipe_pids or ())
    matches: List[TransportMatch] = []

    def _who(ref: HandleRef) -> str:
        name = names.get(ref.pid, "")
        return f"{name} " if name else ""

    def _claim(refs: Sequence[HandleRef]) -> Optional[Tuple[str, float, Tuple[str, ...]]]:
        """Claim level for a cross-role shared pipe, or None to suppress."""
        pids = {ref.pid for ref in refs}
        if pids <= browsers or not (pids & browsers):
            # Both sides browsers (renderers), or no browser at all: not a
            # controller transport story.
            return None
        strong = bool(pids & pipe_transport) or any(classify_handle(ref) for ref in refs)
        if strong:
            return ("consistent with the --remote-debugging-pipe transport (or a stdio capture harness)",
                    0.8, ("shared_debug_transport_handle",))
        if any(is_pipe(ref) and ref.object_name for ref in refs):
            # Named but not debug-shaped: worth a look, nothing more.
            return ("shared named pipe candidate (not debug-shaped; could be unrelated IPC)",
                    0.6, ("shared_pipe_handle",))
        # Unnamed shared object without transport evidence: inherited stdio
        # handles look exactly like this.  Not evidence.
        return None

    # Same kernel object across processes (the strongest claim).
    by_object: Dict[int, List[HandleRef]] = {}
    for refs in holds_by_pid.values():
        for ref in refs:
            if is_pipe_like(ref) and not is_skipped_pipe(ref):
                by_object.setdefault(ref.object_address, []).append(ref)
    matched_refs: Set[Tuple[int, int]] = set()
    for object_address, refs in sorted(by_object.items(), key=lambda item: item[0]):
        if len({ref.pid for ref in refs}) < 2:
            continue
        claim = _claim(refs)
        if claim is None:
            continue
        wording, confidence, flags = claim
        refs = sorted(refs, key=lambda ref: (ref.pid, ref.handle))
        first, last = refs[0], refs[-1]
        name_part = f" ({first.object_name})" if first.object_name else " (anonymous/unnamed pipe)"
        matches.append(TransportMatch(
            "shared_file_object",
            f"{_who(first)}{_display(first)} and {_who(last)}{_display(last)} hold handles to the same pipe object "
            f"{object_address:#x}{name_part}; {wording}",
            tuple(refs), confidence, flags))
        matched_refs.update((ref.pid, ref.handle) for ref in refs)

    # Same named pipe opened by two processes (distinct bodies).
    by_name: Dict[str, List[HandleRef]] = {}
    for refs in holds_by_pid.values():
        for ref in refs:
            if is_pipe_like(ref) and not is_skipped_pipe(ref) and ref.object_name \
                    and (ref.pid, ref.handle) not in matched_refs:
                by_name.setdefault(ref.object_name.lower(), []).append(ref)
    for _key, refs in sorted(by_name.items()):
        if len({ref.pid for ref in refs}) < 2:
            continue
        claim = _claim(refs)
        if claim is None:
            continue
        wording, confidence, flags = claim
        refs = sorted(refs, key=lambda ref: (ref.pid, ref.handle))
        first, last = refs[0], refs[-1]
        matches.append(TransportMatch(
            "shared_pipe_name",
            f"{_who(first)}{_display(first)} and {_who(last)}{_display(last)} open the same named pipe "
            f"{first.object_name}; {wording}",
            tuple(refs), confidence, flags))
        matched_refs.update((ref.pid, ref.handle) for ref in refs)

    # One-sided debug-pipe handles (peer not recovered).
    for pid in sorted(holds_by_pid):
        for ref in sorted(holds_by_pid[pid], key=lambda item: item.handle):
            if (ref.pid, ref.handle) in matched_refs or not classify_handle(ref):
                continue
            matches.append(TransportMatch(
                "debug_pipe",
                f"{_who(ref)}{_display(ref)} to debug-shaped pipe {ref.object_name}",
                (ref,), 0.7, ("handle_debug_pipe",)))
    return matches
