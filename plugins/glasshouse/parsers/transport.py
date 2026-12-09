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

Scope notes, deliberately narrow:
* socket-to-port mapping needs AFD internals and is *not* attempted; TCP
  transports remain netscan's evidence.
* shared-file matching covers pipe objects (named or anonymous) only, so
  ordinary shared DLL/volume file objects do not match everywhere.
* a shared anonymous pipe can also be a stdio capture harness, not the debug
  transport; when the browser command line carries ``--remote-debugging-pipe``
  the match is reported as transport-consistent, otherwise as a candidate.
"""
from __future__ import annotations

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


#: Name hints for agent/attacker debug-pipe transports.
DEBUG_PIPE_HINTS = ("devtools", "playwright", "chromedevtools", "cdp", "debugpipe", "debug.pipe", "chrome.debug")


@dataclass(frozen=True)
class TransportMatch:
    """One resolved transport or debug-pipe handle."""

    kind: str                 # "shared_file_object" | "shared_pipe_name" | "debug_pipe"
    detail: str
    refs: Tuple[HandleRef, ...]
    confidence: float
    flags: Tuple[str, ...]


def is_pipe(ref: HandleRef) -> bool:
    lowered = (ref.object_name or "").lower()
    return "namedpipe" in lowered or "\\pipe\\" in lowered


def is_pipe_like(ref: HandleRef) -> bool:
    """Named pipes plus anonymous (unnamed) file objects: inherited pipe handles."""
    return ref.type_name == "File" and (is_pipe(ref) or not ref.object_name)


def classify_handle(ref: HandleRef) -> str:
    """Return 'debug_pipe' for a file handle to a debug-shaped named pipe."""
    if ref.type_name != "File" or not ref.object_name:
        return ""
    lowered = ref.object_name.lower()
    if is_pipe(ref) and any(hint in lowered for hint in DEBUG_PIPE_HINTS):
        return "debug_pipe"
    return ""


def _display(ref: HandleRef) -> str:
    return f"PID {ref.pid} handle {ref.handle:#x}"


def match_transports(holds_by_pid: Dict[int, Sequence[HandleRef]],
                     browser_pids: Iterable[int],
                     process_names: Optional[Dict[int, str]] = None,
                     debug_pipe_pids: Optional[Set[int]] = None) -> List[TransportMatch]:
    """Match handle rows into debug-transport evidence.

    * ``shared_file_object`` — two processes hold handles whose entries point
      at the same pipe ``_FILE_OBJECT`` body (anonymous/inherited pipes
      included).  Requires one side to be a browser or the pipe named like a
      debug transport.
    * ``shared_pipe_name`` — two processes open the same named pipe (two
      opens, distinct bodies).
    * ``debug_pipe`` — one process holds a handle to a debug-shaped named
      pipe, peer not recovered.

    ``debug_pipe_pids`` marks browsers whose command line carries
    ``--remote-debugging-pipe``; matches involving them are reported as
    transport-consistent rather than merely candidates.
    """
    names = process_names or {}
    browsers = set(browser_pids)
    pipe_transport = set(debug_pipe_pids or ())
    matches: List[TransportMatch] = []

    def _who(ref: HandleRef) -> str:
        name = names.get(ref.pid, "")
        return f"{name} " if name else ""

    def _shared_detail(prefix: str, refs: Sequence[HandleRef], object_part: str) -> Tuple[str, float, Tuple[str, ...]]:
        strong = bool({ref.pid for ref in refs} & pipe_transport) or any(classify_handle(ref) for ref in refs)
        if strong:
            wording = f"consistent with the --remote-debugging-pipe transport (or a stdio capture harness)"
            return (f"{prefix}{object_part}; {wording}", 0.8, ("shared_debug_transport_handle",))
        return (f"{prefix}{object_part}; shared transport candidate (a stdio capture harness also looks like this)",
                0.7, ("shared_pipe_handle",))

    # Same kernel object across processes (the strongest claim).
    by_object: Dict[int, List[HandleRef]] = {}
    for refs in holds_by_pid.values():
        for ref in refs:
            if is_pipe_like(ref):
                by_object.setdefault(ref.object_address, []).append(ref)
    matched_refs: Set[Tuple[int, int]] = set()
    for object_address, refs in sorted(by_object.items(), key=lambda item: item[0]):
        pids = {ref.pid for ref in refs}
        if len(pids) < 2:
            continue
        named_debug = any(classify_handle(ref) for ref in refs)
        if not (pids & browsers) and not named_debug:
            continue
        refs = sorted(refs, key=lambda ref: (ref.pid, ref.handle))
        first, last = refs[0], refs[-1]
        name_part = f" ({first.object_name})" if first.object_name else " (anonymous/unnamed pipe)"
        detail, confidence, flags = _shared_detail(
            f"{_who(first)}{_display(first)} and {_who(last)}{_display(last)} hold handles to the same pipe object "
            f"{object_address:#x}",
            refs, name_part)
        matches.append(TransportMatch("shared_file_object", detail, tuple(refs), confidence, flags))
        matched_refs.update((ref.pid, ref.handle) for ref in refs)

    # Same named pipe opened by two processes (distinct bodies).
    by_name: Dict[str, List[HandleRef]] = {}
    for refs in holds_by_pid.values():
        for ref in refs:
            if is_pipe_like(ref) and ref.object_name and (ref.pid, ref.handle) not in matched_refs:
                by_name.setdefault(ref.object_name.lower(), []).append(ref)
    for _key, refs in sorted(by_name.items()):
        pids = {ref.pid for ref in refs}
        if len(pids) < 2:
            continue
        if not (pids & browsers) and not any(classify_handle(ref) for ref in refs):
            continue
        refs = sorted(refs, key=lambda ref: (ref.pid, ref.handle))
        first, last = refs[0], refs[-1]
        detail, confidence, flags = _shared_detail(
            f"{_who(first)}{_display(first)} and {_who(last)}{_display(last)} open the same named pipe",
            refs, f" {first.object_name}")
        matches.append(TransportMatch("shared_pipe_name", detail, tuple(refs), confidence, flags))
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
