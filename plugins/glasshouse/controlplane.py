"""Recover browser automation control-plane traces from Windows memory."""
from __future__ import annotations
import json
import logging
import time
from datetime import datetime, timezone
import re
from collections import Counter

vollog = logging.getLogger(__name__)

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.renderers import format_hints
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.plugins.windows import cmdline, handles as win_handles, netscan, pslist, psscan, vadinfo
from volatility3.framework.symbols.windows.extensions import network
from .parsers.model import Action, Kind, Risk
from .parsers import cdp, playwright
from .parsers.scan import Hit, MemoryScanner, Region, coverage_record, coverage_summary
from .parsers.rules import EvidenceRecord, find_new_origin_after_sensitive, find_possible_sensitive_transfer
from .parsers.pairing import pair_responses
from .parsers.canary import CanaryMatcher
from .parsers.redact import sanitize_text, redact_text
from .parsers.transport import HandleRef, TransportMatch, match_transports
from .parsers.attribution import BROWSER_NAMES, RUNTIME_NAMES, image_from_command
from .parsers.yaratriage import YaraTriage
from .parsers.corroboration import attach_corroboration
from .parsers.mcp import correlate_agent_intent
from .parsers.attribution import classify_process, derive_child_signals


#: Images with a JIT or generated-code engine: RWX is design, not MALFIND.
_JIT_ENGINE_IMAGES = frozenset({
    "chrome.exe", "msedge.exe", "firefox.exe", "node.exe", "java.exe", "javaw.exe",
    "powershell.exe", "pwsh.exe", "dotnet.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "opera.exe", "brave.exe", "vivaldi.exe", "iexplore.exe",
})


def _user_space_limit(context, layer_name) -> int:
    """User-mode address ceiling for the layer's architecture."""
    architecture = ""
    try:
        architecture = str(context.layers[layer_name].metadata.get("architecture", "")).lower()
    except Exception:
        architecture = ""
    return 0x80000000 if "32" in architecture else _USER_SPACE_LIMIT


def _demote_renderer_content(action) -> None:
    """Cap a renderer-origin record's confidence without hiding other flags."""
    try:
        action.confidence = round(min(float(action.confidence), 0.3), 2)
    except (TypeError, ValueError):
        action.confidence = 0.3
    action.add_flag("renderer_content_may_be_untrusted")


def _jit_expected(role, process_name) -> bool:
    """True when RWX pages are ordinary for this process's runtime."""
    image = (process_name or "").lower().rsplit("\\", 1)[-1]
    return role == "browser" or image in _JIT_ENGINE_IMAGES


def _fetch_netscan_objects(owner):
    """One netscan pass per run, shared by listener selection and correlation.

    Failure degrades to "network layer skipped, reason recorded" on
    ``owner._network_layer_skipped``: the run continues and the reason is
    emitted as its own record.  ``NotImplementedError`` is what XP-era
    images raise (netscan is not implemented there); a symbol-table
    failure is recorded separately.  Neither is evidence that no
    debug-port activity exists.
    """
    cached = getattr(owner, "_netscan_cache", None)
    if cached is not None:
        return cached
    kernel_name = owner.config["kernel"]
    try:
        table = netscan.NetScan.create_netscan_symbol_table(owner.context, kernel_name, owner.config_path)
        objects = list(netscan.NetScan.scan(owner.context, kernel_name, table))
    except NotImplementedError as exc:
        owner._network_layer_skipped = ("network layer skipped: netscan is not implemented for this image "
                                        "(NotImplementedError, common on XP-era images); the rest of the run is "
                                        "unaffected — this is NOT evidence that no debug-port activity exists")
        vollog.warning("Glasshouse netscan correlation SKIPPED (%s): netscan is not implemented for this image (XP-era). Network correlation was NOT attempted — this is NOT evidence that no debug-port activity exists.",
                       type(exc).__name__)
        objects = []
    except Exception as exc:
        owner._network_layer_skipped = ("network layer skipped: the netscan symbol table could not be built "
                                        "for this image (%s)" % type(exc).__name__)
        vollog.warning("Glasshouse netscan correlation SKIPPED (%s): the netscan symbol table could not be built for this image. Network correlation was NOT attempted — this is NOT evidence that no debug-port activity exists.",
                       type(exc).__name__)
        objects = []
    owner._netscan_cache = objects
    return objects


def loopback_listener_pids(netscan_rows) -> set:
    """Owner PIDs of loopback-bound listening sockets (default-scope rule 5).

    A debug transport almost always listens on 127.0.0.1; the owner of such a
    listener is in scope even when its command line says nothing (tools can
    turn CDP on inside a running browser at runtime).  Bare ``_TCP_LISTENER``
    objects have no ``State`` member and their ``get_local_address()`` raises
    (no ``AddrInfo``), so ``dual_stack_sockets()`` is preferred and every read
    is defensive: one malformed object must not hide the rest.
    """
    pids = set()
    for obj in netscan_rows or ():
        try:
            state = getattr(getattr(obj, "State", None), "description", "") or ""
            if state and "LISTEN" not in state.upper():
                continue
            addresses = []
            try:
                addresses = [addr for _family, addr, _remote in obj.dual_stack_sockets()]
            except Exception:
                try:
                    addresses = [obj.get_local_address()]
                except Exception:
                    addresses = []
            if any(_is_loopback(addr) for addr in addresses):
                pids.add(int(obj.get_owner_pid()))
        except Exception:
            continue
    return pids


def _trusted_transport_pairs(matches) -> set:
    """Process pairs whose debug pipe a two-sided handle match proved.

    One-sided ``debug_pipe`` matches (peer unknown, 0.7) are deliberately
    excluded: they show a handle exists, not that a transport connects the
    two processes.
    """
    pairs = set()
    for match in matches or ():
        try:
            if getattr(match, "kind", "") not in ("shared_file_object", "shared_pipe_name"):
                continue
            if getattr(match, "confidence", 0) < 0.8:
                continue
            if "shared_debug_transport_handle" not in (getattr(match, "flags", ()) or ()):
                continue
            pids = {int(ref.pid) for ref in getattr(match, "refs", ())}
            if len(pids) == 2:
                pairs.add(tuple(sorted(pids)))
        except (AttributeError, TypeError, ValueError):
            continue
    return pairs


def _read_process_pe_version(context, config_path, proc, process_name):
    """Best-effort version from the process image PE resource, never heap text."""
    try:
        from volatility3.framework.symbols import intermed
        from volatility3.framework.symbols.windows.extensions import pe
        from volatility3.plugins.windows import verinfo
        table = intermed.IntermediateSymbolTable.create(context, config_path, "windows", "pe", class_types=pe.class_types)
        layer = proc.add_process_layer()
        if not layer:
            return None
        for module in proc.load_order_modules():
            name = module.BaseDllName.get_string().lower()
            if name == process_name.lower():
                return tuple(int(n) for n in verinfo.VerInfo.get_version_information(context, table, layer, int(module.DllBase)))
    except Exception as exc:
        vollog.warning("Glasshouse process PE version unavailable (%s)", type(exc).__name__)
    return None


def _unique_process_generations(rows):
    """Exclude ambiguous pool hits where PID-only joins would conflate lifetimes."""
    groups = {}
    for proc, alive in rows:
        try:
            groups.setdefault(int(proc.UniqueProcessId), []).append((proc, alive))
        except Exception:
            continue
    safe = []
    for pid, group in groups.items():
        live = [item for item in group if item[1]]
        chosen = live if live else group
        if len(chosen) == 1:
            safe.extend(chosen)
        if len(group) > 1:
            vollog.warning("Glasshouse PID %d has %d process generations; ambiguous pool remnants excluded", pid, len(group))
    return safe


def _valid_parent_lifetime(parent_created, child_created, parent_exit=None):
    if parent_created is None or child_created is None or parent_created > child_created:
        return False
    return parent_exit is None or parent_exit <= 0 or parent_exit >= child_created


def aggregate_hits(hits, all_hits=False):
    """Group duplicate actions by default, or retain every hit/offset on request."""
    if all_hits:
        return [(hit, 1) for hit in hits]
    counts = {}
    for hit in hits:
        key = hit.action.key()
        if key not in counts:
            counts[key] = [hit, 0]
        counts[key][1] += 1
    return list(counts.values())


#: Upper bound of the user-mode canonical range; a "process" whose VADs start
#: above this is pool residue pointing at a reused page table, not a process.
_USER_SPACE_LIMIT = 0x800000000000
#: Per-process handle-table rows kept before evidence is capped.
HANDLE_ENTRY_CAP = 8192
#: Ceiling for a single process's handle walk, so one huge table cannot eat
#: the whole global budget.
_PER_PROCESS_HANDLE_SECONDS = 30.0
#: Default wall-clock budget for the whole handle walk.  One number is used by
#: the option declaration, the config fallback and the per-process default, so
#: the documented timeout is the one that runs.
HANDLE_WALK_SECONDS = 120.0
#: Rows whose names are pipe-shaped are kept before unrelated File handles when
#: the entry cap truncates a table.
_PIPE_NAME_HINTS = ("\\pipe\\", "namedpipe", "device\\namedpipe")
#: Every YARA-derived row carries this label; a rule match is a content
#: triage signal and never evidence of an action or of malicious activity.
YARA_TRIAGE_LABEL = "TRIAGE SIGNAL ONLY — not evidence of malicious activity; not protocol evidence"


def timesketch_fields(record, fallback_when=None, fallback_desc="process create time used as fallback; no wall-clock time recovered from the record"):
    """Timesketch-importable fields for one JSONL record.

    Adds ``message``, ``datetime`` (ISO-8601, UTC) and ``timestamp_desc`` so
    the JSONL timeline imports into Timesketch without further formatting.
    The Timesketch importer requires ``message``/``datetime``/``timestamp_desc``
    on every row, so records without a recovered wall-clock time fall back to
    ``fallback_when`` (epoch ms — typically the owning process's create time,
    else the image capture time) and say so in ``timestamp_desc``.  Without a
    usable fallback ``datetime`` is omitted and the ordering claim stays
    memory-offset only.
    """
    fields = {
        "message": sanitize_text(
            f"{record.get('process', '?')} [{record.get('pid', '?')}] "
            f"{record.get('action', '?')}: {record.get('method', '?')} "
            f"{record.get('target') or ''} risk={record.get('risk', '?')}"
        )[:512],
    }

    def _epoch_ms(value):
        if isinstance(value, bool):
            return None
        if isinstance(value, str):
            try:
                value = float(value.strip())
            except ValueError:
                return None
        return value if isinstance(value, (int, float)) else None

    fields["time_source"] = None
    fallback_source = "image_capture" if fallback_desc.startswith("image capture") else "process_create"
    for value, desc, source in ((_epoch_ms(record.get("time")),
                         "wall-clock time recovered from the protocol record", "record"),
                        (_epoch_ms(fallback_when), fallback_desc, fallback_source)):
        if value is None:
            continue
        try:
            fields["datetime"] = datetime.fromtimestamp(value / 1000, tz=timezone.utc).isoformat()
            fields["timestamp_desc"] = desc
            fields["time_source"] = source
            break
        except (TypeError, ValueError, OverflowError, OSError, ArithmeticError):
            continue
    else:
        fields["timestamp_desc"] = "no wall-clock time recovered; ordering is memory-offset only"
    return fields


_SCRIPT_EXTENSIONS = (".js", ".mjs", ".cjs", ".ts", ".tsx", ".py", ".pyw",
                      ".ps1", ".rb", ".php", ".lua", ".wsf")

_INTEGRITY_LEVELS = {0x1000: "Low", 0x2000: "Medium", 0x2100: "MediumPlus",
                     0x3000: "High", 0x4000: "System"}


def _sid_string(sid) -> Optional[str]:
    """Format a kernel SID object as an S-R-I-S string; None when unreadable."""
    try:
        formatted = sid.format()
        if formatted:
            return str(formatted)
    except Exception:
        pass
    try:
        authority = int.from_bytes(bytes(int(b) for b in sid.IdentifierAuthority.Value), "big")
        count = min(int(sid.SubAuthorityCount), 15)
        sub = "-".join(str(int(sid.SubAuthority[index])) for index in range(count))
        return f"S-1-{authority}-{sub}" if sub else f"S-1-{authority}"
    except Exception:
        return None


def _token_context(proc) -> dict:
    """Best-effort Token SID / integrity level / session from kernel structures.

    Every read is guarded: a partial picture (e.g. session only) is emitted, a
    failed one is omitted — never guessed.  The SID half mirrors what
    ``windows.getsids`` does; the integrity level is the Mandatory Label group
    (S-1-16-*) inside the token's groups.
    """
    info = {}
    try:
        info["session"] = int(proc.get_session_id())
    except Exception:
        pass
    try:
        token = proc.Token.dereference().cast("_TOKEN")
        try:
            sid_text = _sid_string(token.TokenUser.Sid.dereference())
            if sid_text:
                info["sid"] = sid_text
        except Exception:
            pass
        try:
            groups = token.Groups.Groups
            for index in range(min(int(token.Groups.GroupCount), 128)):
                sid_text = _sid_string(groups[index].Sid.dereference())
                if sid_text and sid_text.startswith("S-1-16-"):
                    try:
                        level = int(sid_text.rsplit("-", 1)[1])
                    except ValueError:
                        level = -1
                    info["integrity"] = _INTEGRITY_LEVELS.get(level, sid_text)
                    break
        except Exception:
            pass
    except Exception:
        pass
    return info


def script_mapping_detail(path, start, token=None, created=None,
                          parent_pid=None, parent_name=None,
                          parent_delta_s=None, role=None) -> str:
    """Describe a mapped script; call it a driver only for controller roles."""
    label = "driver script" if role == "controller" else "mapped script file"
    detail = f"{label}: {path} (mapped from disk, VAD 0x{start:x})"
    chain = []
    if created:
        chain.append(f"process created {created}")
    if parent_pid is not None:
        chain.append(f"parent PID {parent_pid}" + (f" {parent_name}" if parent_name else ""))
    if parent_delta_s is not None:
        chain.append(f"+{parent_delta_s:.1f} s after the parent")
    if chain:
        detail += "; launch chain: " + ", ".join(chain)
    if token:
        detail += "; token: " + ", ".join(f"{key} {value}" for key, value in token.items())
    return detail


def handle_transport_rows(matches, names, incomplete_pids=(), errors=None, walk_partial=False):
    """Build evidence rows from transport matches (pure, testable).

    ``incomplete_pids`` are processes whose handle walk was truncated,
    time-boxed, or skipped by the walk budget; ``walk_partial`` says the
    overall budget expired mid-walk.  Affected rows get a
    ``handle_walk_partial`` flag so an incomplete picture never reads as a
    complete one.  Malformed matches are skipped and counted in ``errors``
    (a list, when the caller wants ``transport_row_errors``).
    """
    rows = []
    incomplete = set(incomplete_pids or ())
    for match in matches:
        try:
            refs = match.refs
            if not refs:
                # A match without refs is malformed evidence, not a reason to
                # kill the run over an image that took ten minutes to scan.
                if errors is not None:
                    errors.append(match)
                vollog.warning("Glasshouse skipped transport match with no refs (%s)",
                               getattr(match, "kind", "?"))
                continue
            anchor = refs[0]
            detail = match.detail
            flags = list(match.flags)
            if walk_partial or any(ref.pid in incomplete for ref in refs):
                if "handle_walk_partial" not in flags:
                    flags.append("handle_walk_partial")
                detail = detail + "; handle walk incomplete for at least one involved process"
        except Exception as exc:
            if errors is not None:
                errors.append(match)
            vollog.warning("Glasshouse skipped malformed transport match (%s)", type(exc).__name__)
            continue
        rows.append({
            "pid": anchor.pid, "process": names.get(anchor.pid, "unknown.exe"),
            "role": "transport", "role_evidence": list(match.flags), "time": None,
            "framework": "kernel", "action": "debug_transport",
            "method": "HANDLE." + match.kind,
            "target": "; ".join(f"pid={ref.pid}:handle={ref.handle:#x}:object={ref.object_address:#x}" for ref in refs),
            "detail": detail,
            "risk": "medium" if "shared_debug_transport_handle" in match.flags else "low",
            "flags": flags, "count": 1, "offset": None,
            "session": "", "message_id": None, "source": "handles",
            "outcome": None, "confidence": match.confidence,
            "corroboration": [],
        })
    return rows


def _is_loopback(address) -> bool:
    """Any loopback form: 127.0.0.0/8, ::1, IPv4-mapped ::ffff:127.x.x.x."""
    text = str(address).strip().lower()
    if text in ("localhost", "::1", "0:0:0:0:0:0:0:1"):
        return True
    if text.startswith("::ffff:"):
        text = text[7:]
    return text.startswith("127.")


#: Ports Chrome genuinely opens for its own services (Cast, mDNS/DNS-SD, SSDP,
#: XMPP-based sync).  An unflagged listener on one of these is not evidence of
#: an in-process CDP endpoint and used to flood real images.
_BROWSER_SERVICE_PORTS = frozenset({1900, 5353, 8008, 8009, 5222, 5223})


class ControlPlane(interfaces.plugins.PluginInterface):
    """Scan likely browser and controller processes, returning normalized events."""
    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls):
        return [
            requirements.ModuleRequirement(name="kernel", description="Windows kernel", architectures=["Intel32", "Intel64"]),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(3, 0, 0)),
            requirements.ListRequirement(name="pid", description="Limit to these process IDs", element_type=int, optional=True),
            requirements.ChoiceRequirement(name="scope", description="Processes to scan", choices=["auto", "browsers", "controllers", "all"], default="auto", optional=True),
            requirements.BooleanRequirement(name="cve-context", description="Add limited offline advisory context using process image PE versions", default=False, optional=True),
            requirements.BooleanRequirement(name="list-processes", description="List classified processes without scanning memory or handles", default=False, optional=True),
            requirements.BooleanRequirement(name="include-shared", description="Include image-backed/shared memory", default=False, optional=True),
            requirements.BooleanRequirement(name="dead-processes", description="Include terminated-but-unreclaimed processes found by pool scan (psscan)", default=True, optional=True),
            requirements.BooleanRequirement(name="no-redact", description="DANGEROUS: disable secret redaction (isolated lab use only; requires --confirm-no-redact)", default=False, optional=True),
            requirements.BooleanRequirement(name="confirm-no-redact", description="Confirm --no-redact for an isolated lab; output will contain raw secrets from the image", default=False, optional=True),
            requirements.BooleanRequirement(name="all-calls", description="Include otherwise noisy Playwright calls", default=False, optional=True),
            requirements.BooleanRequirement(name="all-hits", description="Emit each recovered instance with its own offset", default=False, optional=True),
            requirements.BooleanRequirement(name="stats", description="Log scanner candidate/rejection/hit summary", default=False, optional=True),
            requirements.BooleanRequirement(name="skip-net", description="Skip best-effort netscan correlation", default=False, optional=True),
            requirements.IntRequirement(name="max-region-mb", description="Mark VADs above this size as large (still scanned)", default=512, optional=True),
            requirements.IntRequirement(name="handle-walk-timeout", description="Wall-clock budget in seconds for the whole handle-table walk (0 = no budget)", default=int(HANDLE_WALK_SECONDS), optional=True),
            requirements.IntRequirement(name="max-scan-mb", description="Maximum unique bytes scanned per VAD", default=2048, optional=True),
            requirements.IntRequirement(name="rule-span-mb", description="Maximum memory-offset span for co-occurrence rules", default=16, optional=True),
            requirements.StringRequirement(name="jsonl", description="Optional JSON Lines output path (Timesketch-compatible message/datetime/timestamp_desc fields)", optional=True),
            requirements.StringRequirement(name="image-capture-time", description="Image capture time (ISO-8601 or epoch ms); the Timesketch datetime fallback for rows without wall-clock times", optional=True),
            requirements.StringRequirement(name="canary-file", description="File with canary content to locate via salted hashes (verification; plaintext never reported)", optional=True),
            requirements.StringRequirement(name="canary-salt", description="Hex salt for canary digests (default: random per run, printed for verification)", optional=True),
            requirements.StringRequirement(name="yara-file", description="YARA rules for content triage only (triage signal, never protocol evidence)", optional=True),
        ]

    def _candidates(self):
        kernel_name = self.config["kernel"]
        pid_filter = pslist.PsList.create_pid_filter(self.config.get("pid", None))
        scope = self.config.get("scope", "auto")
        self._candidate_diagnostics = []
        self._candidate_total = 0
        self._cmdline_unavailable = 0
        try:
            processes = list(pslist.PsList.list_processes(
                context=self.context, kernel_module_name=kernel_name, filter_func=lambda _proc: False
            ))
        except Exception as exc:
            vollog.warning("Glasshouse process enumeration failed (%s)", type(exc).__name__)
            return

        # Short-lived agent scripts have often exited by capture time; pool
        # scanning (psscan) still finds their EPROCESS objects.
        rows = []
        seen_offsets = set()
        psscan_only_pids = set()
        self._proc_origins = {}
        for proc in processes:
            rows.append((proc, True))
            try:
                seen_offsets.add(int(proc.vol.offset))
            except Exception:
                pass
        if self.config.get("dead-processes", True) and not self.config.get("list-processes", False):
            try:
                for proc in psscan.PsScan.scan_processes(self.context, kernel_name):
                    try:
                        offset = int(proc.vol.offset)
                    except Exception:
                        continue
                    if offset in seen_offsets:
                        continue
                    seen_offsets.add(offset)
                    rows.append((proc, False))
            except Exception as exc:
                vollog.warning("Glasshouse psscan unavailable (%s); terminated processes not enumerated", type(exc).__name__)

        # PID-only downstream joins cannot distinguish multiple EPROCESS
        # generations. Retain the live process, but suppress colliding pool
        # remnants; when only ghosts collide, suppress all rather than join
        # unrelated process, handle and socket evidence.
        self._candidate_total = len(rows)
        # --list-processes flows through the same wiring below (its cmdline
        # and handle reads are skipped via the tables/transport guards), so
        # the listing shows exactly the selection the scan would use,
        # including parent/child rules and per-PID include/exclude reasons.
        original_rows = rows
        rows = _unique_process_generations(rows)
        retained = {id(proc) for proc, _alive in rows}
        for proc, _alive in original_rows:
            if id(proc) in retained:
                continue
            try:
                excluded_pid = int(proc.UniqueProcessId)
                excluded_name = utility.array_to_string(proc.ImageFileName).lower()
            except Exception:
                excluded_pid, excluded_name = -1, "unknown.exe"
            self._candidate_diagnostics.append({"pid": excluded_pid, "name": excluded_name, "role": "unknown",
                                                "evidence": ["pid_collision_excluded"], "selected": False})
        process_rows = []
        by_pid = {}
        children = {}
        self._proc_meta = {}
        cmdline_errors = {}
        for proc, alive in rows:
            try:
                pid = int(proc.UniqueProcessId)
            except Exception as exc:
                vollog.warning("Glasshouse skipped process with unreadable PID (%s)", type(exc).__name__)
                continue
            try:
                name = utility.array_to_string(proc.ImageFileName).lower()
            except Exception as exc:
                name = "unknown.exe"
                vollog.warning("Glasshouse PID %d image-name lookup failed (%s)", pid, type(exc).__name__)
            command = ""
            cmdline_attempts = []
            try:
                symbol_name = self.context.modules[kernel_name].symbol_table_name
            except Exception as exc:
                symbol_name = None
                cmdline_attempts.append("symbol-table:%s" % type(exc).__name__)
            tables = () if self.config.get("list-processes", False) else dict.fromkeys(x for x in (symbol_name, kernel_name) if x)
            for table_name in tables:
                try:
                    command = cmdline.CmdLine.get_cmdline(self.context, table_name, proc) or ""
                    cmdline_attempts.append("%s:%s" % (table_name, "ok" if command else "empty"))
                    if command:
                        break
                except Exception as exc:
                    cmdline_attempts.append("%s:%s" % (table_name, type(exc).__name__))
            cmdline_error = None
            if not command and not self.config.get("list-processes", False):
                self._cmdline_unavailable += 1
                # Report every attempt in table order.  The fallback table name
                # raises SymbolError on its own, which previously masked the
                # primary symbol-table failure behind the last error seen.
                cmdline_error = "; ".join(cmdline_attempts) or "not-attempted"
                vollog.warning("Glasshouse PID %d command line unavailable (%s)", pid, cmdline_error)
            cmdline_errors[id(proc)] = cmdline_error
            try:
                parent_pid = int(proc.InheritedFromUniqueProcessId)
            except Exception:
                parent_pid = None
            try:
                created_ms = proc.get_create_time().timestamp() * 1000.0
            except Exception:
                created_ms = None
            self._proc_meta.setdefault(pid, (name, parent_pid, created_ms))
            self._proc_origins[pid] = "pslist" if alive else "psscan"
            if not alive:
                psscan_only_pids.add(pid)
            row = (proc, pid, name, command, parent_pid)
            process_rows.append(row)
            by_pid.setdefault(pid, row)

        # Parent PID is not an identity. Require temporal compatibility and
        # suppress unverifiable relationships rather than joining generations.
        safe_process_rows = []
        for proc, pid, name, command, parent_pid in process_rows:
            parent = by_pid.get(parent_pid)
            child_time = self._proc_meta[pid][2]
            parent_time = self._proc_meta.get(parent_pid, (None, None, None))[2]
            parent_exit = None
            if parent:
                try:
                    parent_exit = parent[0].get_exit_time().timestamp() * 1000.0
                except Exception:
                    pass
            valid = bool(parent and parent_pid != pid and
                         _valid_parent_lifetime(parent_time, child_time, parent_exit))
            if valid:
                children.setdefault(parent_pid, []).append((name, command))
            else:
                parent_pid = None
            safe_process_rows.append((proc, pid, name, command, parent_pid))
        process_rows = safe_process_rows
        by_pid = {row[1]: row for row in process_rows}

        if self.config.get("list-processes", False):
            handle_matches, kernel_signals = [], {}
        else:
            handle_matches, kernel_signals = self._resolve_transports(
                self._transport_walk_rows(process_rows, by_pid, children, scope))
        self._transport_matches = handle_matches
        self._transport_names = {pid: row[2] for pid, row in by_pid.items()}
        # Default-scope rule 5: owners of loopback listeners are in scope when
        # netscan is available.  One shared netscan pass feeds both this
        # selection and the later correlation rows.
        listener_pids = set()
        if not self.config.get("list-processes", False) and not self.config.get("skip-net", False):
            try:
                listener_pids = loopback_listener_pids(_fetch_netscan_objects(self))
            except Exception as exc:
                vollog.warning("Glasshouse loopback-listener selection skipped (%s); other selection rules unaffected",
                               type(exc).__name__)
        for proc, pid, name, command, parent_pid in process_rows:
            filter_error = None
            try:
                filtered = bool(pid_filter(proc))
            except Exception as exc:
                # The pid filter dereferences the process object itself; a
                # partial EPROCESS must not abort the whole selection.
                filtered = False
                filter_error = type(exc).__name__
            parent = by_pid.get(parent_pid)
            parent_name, parent_command = (parent[2], parent[3]) if parent else (None, "")
            child_signals = derive_child_signals(children.get(pid, []))
            classification = classify_process(name, command, scope, parent_name, parent_command,
                                              child_signals=child_signals,
                                              kernel_signals=kernel_signals.get(pid, []),
                                              loopback_listener=pid in listener_pids)
            evidence = list(classification.evidence)
            if self.config.get("list-processes", False):
                evidence.append("cmdline_not_attempted_listing_only")
                evidence.append("active_process_list_only")
            if pid in psscan_only_pids:
                evidence.append("not_in_active_process_list")
            if filter_error:
                evidence.append("pid_filter_error:" + filter_error)
            if filtered:
                evidence.append("pid_filter_excluded")
            selected = classification.selected and not filtered
            self._candidate_diagnostics.append({"pid": pid, "name": name, "role": classification.role,
                                                "evidence": evidence, "selected": selected,
                                                "reason": classification.reason,
                                                "cmdline_error": cmdline_errors.get(id(proc))})
            if selected:
                yield proc, pid, name, command, classification.role, evidence

    def _network_actions(self, browser_pids, process_info):
        """Correlate netscan sockets with browser remote-debugging activity.

        Volatility emits listening sockets as bare ``_TCP_LISTENER`` objects
        and only endpoints as ``_TCP_ENDPOINT`` (which subclass the listener
        type), so both pools must be read.  A browser-owned listener with no
        debugging flag at all is itself evidence: tools like CDP-Enable-BOF
        turn CDP on inside a running browser at runtime, leaving the socket
        but no command-line flag (and Chrome 136+ ignores the flag for the
        default profile anyway).
        """
        objects = _fetch_netscan_objects(self)
        if getattr(self, "_network_layer_skipped", None):
            return []

        expected_ports = set()
        dynamic_port_pids = set()
        for pid, (_name, command) in browser_pids.items():
            # Chromium declares --remote-debugging-port[=N]; Firefox's RDP
            # uses -start-debugger-server [port]; Playwright's Juggler variant
            # uses -juggler=PORT.  All three leave a listener worth matching.
            declared = [int(value) for value in re.findall(
                r"(?:^|\s)(?:--remote-debugging-port|-start-debugger-server|-juggler)(?:=|\s+)(\d+)",
                (command or "").lower()
            )]
            expected_ports.update(port for port in declared if port > 0)
            if 0 in declared:
                dynamic_port_pids.add(pid)

        # A fixed declared port is exact evidence.  Port zero asks Chromium to
        # bind an ephemeral listener, so correlate that PID's listener first,
        # then accept endpoints targeting the discovered ports.
        def _matched(pid, port):
            return port in expected_ports or pid in dynamic_port_pids

        def _member(obj, *names):
            for name in names:
                try:
                    value = getattr(obj, name)
                except Exception:
                    continue
                if value is not None:
                    return value
            return None

        listeners = []             # (pid, local_addr, local_port, matched)
        inbound = []               # browser-owned sockets accepted on a correlated port
        candidate_endpoints = []   # (pid, local_addr, local_port, remote_addr, remote_port, state)
        object_errors = 0
        for obj in objects:
            try:
                is_endpoint = isinstance(obj, network._TCP_ENDPOINT)
                if not is_endpoint and not isinstance(obj, network._TCP_LISTENER):
                    continue
                pid = int(obj.get_owner_pid())
                if not is_endpoint:
                    # Bare TcpL objects carry Port/LocalAddr — they have NO
                    # LocalPort, State, or AddrInfo member (see the netscan
                    # symbol tables), so read the members that exist or real
                    # dumps silently drop every bare listener here.
                    port_value = _member(obj, "Port", "LocalPort")
                    if port_value is None:
                        raise ValueError("listener without port member")
                    local_port = int(port_value)
                    local_addr = None
                    try:
                        local_addr = obj.get_local_address()
                    except Exception:
                        local_addr = None
                    if local_addr is None:
                        try:
                            for _ver, laddr, _raddr in obj.dual_stack_sockets():
                                local_addr = laddr
                                break
                        except Exception:
                            local_addr = None
                    # The same expected_ports test runs in this branch: a bare
                    # kernel-proven listener on a declared debug port is strong
                    # evidence (0.7), not a no_debug_port_flag guess (0.45).
                    if pid in browser_pids:
                        listeners.append((pid, local_addr, local_port, _matched(pid, local_port)))
                    continue
                port_value = _member(obj, "LocalPort", "Port")
                if port_value is None:
                    raise ValueError("endpoint without port member")
                local_port = int(port_value)
                local_addr = obj.get_local_address()
                remote_port = int(obj.RemotePort)
                remote_addr = obj.get_remote_address()
                try:
                    state = str(obj.State.description).upper()
                except Exception:
                    state = "UNKNOWN"
                if "LISTEN" in state:
                    if pid in browser_pids:
                        listeners.append((pid, local_addr, local_port, _matched(pid, local_port)))
                elif pid in browser_pids:
                    # Accepted connection to a browser socket (e.g. a remote
                    # client of a debug port bound to 0.0.0.0); scored below.
                    inbound.append((pid, local_addr, local_port, remote_addr, remote_port, state))
                elif pid not in browser_pids:
                    candidate_endpoints.append((pid, local_addr, local_port, remote_addr, remote_port, state))
            except Exception:
                object_errors += 1
        if object_errors:
            vollog.warning("Glasshouse ignored %d malformed/unreadable netscan objects", object_errors)

        # Socket pairs are the primary gate (kernel 4-tuple evidence); the
        # cmdline-declared ports are corroboration only.  A pair exists when a
        # client endpoint and a browser listener/accepted endpoint agree on
        # the port tuple — no declared port required.
        correlated_ports = set(expected_ports)
        correlated_ports.update(port for pid, _address, port, matched in listeners if matched)
        unflagged_listener_ports = {port for pid, _address, port, matched in listeners if not matched}
        listener_ports = correlated_ports | unflagged_listener_ports
        inbound = [item for item in inbound if item[2] in listener_ports]
        endpoints = [item for item in candidate_endpoints
                     if item[4] in listener_ports or item[4] in expected_ports]

        def _addr_compatible(first, second):
            if first is None or second is None:
                return True
            sa, sb = str(first), str(second)
            return sa == sb or (_is_loopback(sa) and _is_loopback(sb))

        # Pair each client endpoint with the browser listener it targets:
        # remote_port == listener port, addresses compatible.  The pair names
        # both owners ("PID A is the client of PID B's debug port") — the
        # listener row alone only says a port exists.
        listener_by_port = {}
        for lpid, laddr, lport, lmatched in listeners:
            listener_by_port.setdefault(int(lport), []).append((lpid, laddr, lmatched))

        def _pair_listener(remote_port, remote_addr):
            for lpid, laddr, lmatched in listener_by_port.get(int(remote_port), ()):
                if _addr_compatible(laddr, remote_addr):
                    return lpid, lmatched
            return None, None

        client_by_ports = {(int(local_port), int(remote_port)): pid
                           for pid, _la, local_port, _ra, remote_port, _st in candidate_endpoints}
        servers_by_local_port = {}
        for server in inbound:
            servers_by_local_port.setdefault(int(server[2]), []).append(server)

        actions = []
        skipped_service_ports = {}
        for pid, address, port, matched in listeners:
            display_address = str(address) if address is not None else "unknown"
            if matched:
                detail = ("listener matches ephemeral browser remote-debugging-port=0" if pid in dynamic_port_pids
                          else "listener matches a declared browser debugging port")
                flags = ["debug_port_listener"] + (["debug_port_ephemeral"] if pid in dynamic_port_pids else [])
                confidence = .55 if pid in dynamic_port_pids else .7
            elif port in _BROWSER_SERVICE_PORTS:
                # Cast/mDNS/SSDP/XMPP listeners are ordinary browser services,
                # not a debug endpoint: skipping them is deliberate, and the
                # count is reported instead of hidden.
                skipped_service_ports[port] = skipped_service_ports.get(port, 0) + 1
                continue
            else:
                detail = "browser-owned TCP listener with no matching --remote-debugging-port flag (possible in-process CDP enablement)"
                flags = ["debug_port_listener", "no_debug_port_flag"]
                confidence = .45
            actions.append((pid, browser_pids[pid][0], Action(
                "network", "observation", "TCP.debug_listener", Kind.NETWORK,
                target=f"{display_address}:{port}", detail=detail,
                risk=Risk.MEDIUM, flags=flags, confidence=confidence,
            )))
        for pid, local_addr, local_port, remote_addr, remote_port, state in inbound:
            client_pid = client_by_ports.get((int(remote_port), int(local_port)))
            pairing = f"; client PID {client_pid} of this accepted connection" if client_pid is not None else ""
            state_flag = ("connection_state_established" if "ESTABLISHED" in str(state).upper()
                          else "connection_state_weak")
            actions.append((pid, browser_pids[pid][0], Action(
                "network", "observation", "TCP.debug_client", Kind.NETWORK,
                target=f"{str(local_addr) if local_addr is not None else 'unknown'}:{local_port}",
                detail=(f"connection to browser debug port from {remote_addr} ({state}); "
                        f"covers remote clients of listeners bound to 0.0.0.0{pairing}"),
                risk=Risk.MEDIUM,
                flags=["debug_port_client", "inbound_debug_connection", state_flag]
                      + (["debug_client_pairing", "socket_4tuple_pair"] if client_pid is not None else []),
                confidence=.65,
            )))
        for pid, local_addr, local_port, remote_addr, remote_port, state in endpoints:
            process_name = process_info.get(pid, ("unknown.exe",))[0]
            loopback = _is_loopback(remote_addr)
            server_pid, listener_matched = _pair_listener(remote_port, remote_addr)
            # Full 4-tuple join (field values only, never object identity):
            # an accepted browser endpoint whose remote port is this client's
            # local port and whose local port is the listener's port.
            quad = None
            for server in servers_by_local_port.get(int(remote_port), ()):
                if (int(server[4]) == int(local_port)
                        and _addr_compatible(server[3], local_addr)
                        and _addr_compatible(server[1], remote_addr)):
                    quad = server
                    break
            if quad is not None and server_pid is None:
                server_pid = quad[0]
            observed_states = [str(state)] + ([str(quad[5])] if quad is not None else [])
            if quad is None:
                state_flag = "connection_state_unverified"
            elif all("ESTABLISHED" in part.upper() for part in observed_states):
                state_flag = "connection_state_established"
            else:
                state_flag = "connection_state_weak"
            if server_pid is not None:
                detail = (f"PID {pid} is the client of PID {server_pid}'s debug port {remote_port} "
                          f"({'loopback' if loopback else 'non-loopback'}, ")
                detail += (f"{'/'.join(observed_states)} on both ends)" if quad is not None
                           else f"{state}; accepted server endpoint not observed)")
                if listener_matched is False:
                    detail += "; listener carries no debugging flag (possible in-process CDP enablement)"
                flags = ["debug_port_client", "debug_client_pairing", state_flag] \
                    + (["socket_4tuple_pair"] if quad is not None else []) \
                    + ([] if loopback else ["non_loopback_debug_target"]) \
                    + (["no_debug_port_flag"] if listener_matched is False else [])
                # Same tiering as the listener rows: a declared-port pair is
                # strong (0.65 loopback), a no-flag pair keeps the weak 0.45.
                confidence = .45 if listener_matched is False else (.65 if loopback else .5)
            else:
                detail = (f"{'loopback' if loopback else 'non-loopback'} connection to browser debug port "
                          f"{remote_port} ({state}); listener owner not identified")
                flags = ["debug_port_client", "cmdline_port_corroborated", state_flag] \
                    + ([] if loopback else ["non_loopback_debug_target"])
                confidence = .65 if loopback else .5
            actions.append((pid, process_name, Action(
                "network", "observation", "TCP.debug_client", Kind.NETWORK,
                target=f"{str(local_addr) if local_addr is not None else 'unknown'}:{local_port}",
                detail=detail, risk=Risk.MEDIUM, flags=flags, confidence=confidence,
            )))
        if skipped_service_ports:
            self._network_service_ports = dict(sorted(skipped_service_ports.items()))
            vollog.info("Glasshouse netscan: skipped flagged-less browser listener(s) on known browser service ports %s (counts per port)",
                        self._network_service_ports)
        return actions

    @staticmethod
    def _annotate_hit(hit, jit_expected=False):
        """Score recovered hits on provenance, not only on 'method is known'.

        A message carved from a file-backed region (page cache, hostile page
        content ingested by an agent) is weaker evidence than one from a
        private heap, and an RWX region is suspicious (malfind-style) — except
        inside a browser, where V8 allocates RWX pages for JIT as a matter of
        course, so it is recorded as information and never raises risk.
        An unexpected Hit/Action shape must never kill a scan that already
        spent ten minutes reading memory: the hit is kept, flagged with
        ``annotate_error`` where the action can hold flags, and processing
        continues.
        """
        try:
            region = hit.region
            action = hit.action
            if region is None:
                return
            if region.path:
                action.add_flag("file_backed_evidence")
                action.confidence = round(action.confidence * 0.6, 2)
            protection = (region.protection or "").upper()
            if "EXECUTE" in protection and "WRITE" in protection:
                if jit_expected:
                    action.add_flag("rwx_region_browser_jit")
                else:
                    action.add_flag("rwx_region", Risk.MEDIUM)
        except Exception as exc:
            try:
                hit.action.add_flag("annotate_error")
            except Exception:
                pass  # a bare-string action cannot hold flags; the hit is still kept
            vollog.warning("Glasshouse hit annotation skipped for unexpected Action shape (%s); hit kept",
                           type(exc).__name__)

    def _read_handles(self, proc, pid, time_budget=None):
        """Walk one process handle table into transport.HandleRef rows.

        Real kernel-object work: handle table -> _HANDLE_TABLE_ENTRY ->
        _OBJECT_HEADER -> object body address and name.  The body address is
        what proves two processes share one pipe object.  Two safety valves
        keep a real dump from stalling the run: an entry cap and a wall-clock
        budget (a pathological or hostile table stops the walk, it does not
        stop the scan).  Pipe-shaped file handles are kept ahead of unrelated
        entries, so the cap cannot silently discard the debug pipe.
        """
        rows = []
        if time_budget is None:
            time_budget = HANDLE_WALK_SECONDS
        started = time.monotonic()
        try:
            object_table = proc.ObjectTable
        except Exception:
            return rows
        kernel_name = self.config["kernel"]
        try:
            type_map = win_handles.Handles.get_type_map(self.context, kernel_name)
            cookie = win_handles.Handles.find_cookie(self.context, kernel_name)
        except (exceptions.SymbolError, exceptions.SymbolSpaceError) as exc:
            vollog.warning("Glasshouse handle walk SKIPPED (%s): symbol/type-map problem — this affects ALL processes (symbol set or Windows version mismatch), not just PID %d",
                           type(exc).__name__, pid)
            return rows
        except exceptions.InvalidAddressException as exc:
            vollog.warning("Glasshouse handle walk SKIPPED (%s): kernel structure unreadable — likely an image/symbol version mismatch affecting ALL processes",
                           type(exc).__name__)
            return rows
        except Exception as exc:
            vollog.warning("Glasshouse PID %d handle walk skipped: type map unavailable (%s; process-specific failure)",
                           pid, type(exc).__name__)
            return rows
        truncated = False
        time_boxed = False
        priority, rest = [], []
        # The debug-pipe handle sits at an arbitrary index in table order, so a
        # plain first-N cap can drop exactly the evidence that matters.  Keep
        # pipe-shaped File handles first, then fill the remaining budget with
        # whatever else the table holds.
        entries_seen = 0
        try:
            for entry in win_handles.Handles.handles(self.context, kernel_name, object_table):
                if time.monotonic() - started > time_budget:
                    time_boxed = True
                    break
                entries_seen += 1
                if entries_seen > HANDLE_ENTRY_CAP * 4:
                    # Bound the WORK as well as the output: a 50k-handle table
                    # must not be fully decoded just to keep 8k rows.
                    truncated = True
                    break
                try:
                    obj_type = entry.get_object_type(type_map, cookie)
                    if not obj_type:
                        continue
                    obj_name = ""
                    if obj_type == "File":
                        try:
                            obj_name = str(entry.Body.cast("_FILE_OBJECT").file_name_with_device() or "")
                        except Exception as exc:
                            # Not every "File" handle is castable to
                            # _FILE_OBJECT; log it, because a failed cast here
                            # can hide a pipe name we care about.
                            vollog.debug("Glasshouse PID %d handle %#x: File object cast to _FILE_OBJECT failed (%s); name may be missing",
                                         pid, int(entry.HandleValue), type(exc).__name__)
                            obj_name = ""
                    if not obj_name:
                        try:
                            obj_name = str(entry.NameInfo.Name.String or "")
                        except Exception:
                            obj_name = ""
                    ref = HandleRef(pid, int(entry.HandleValue), int(entry.Body.vol.offset),
                                    str(obj_type), obj_name)
                    lowered = obj_name.lower()
                    pipe_shaped = (str(obj_type) == "File"
                                   and (not obj_name
                                        or any(hint in lowered for hint in _PIPE_NAME_HINTS)))
                    (priority if pipe_shaped else rest).append(ref)
                except Exception:
                    continue
        except Exception as exc:
            vollog.warning("Glasshouse PID %d handle table walk failed (%s); transport evidence incomplete",
                           pid, type(exc).__name__)
        rows = (priority + rest)[:HANDLE_ENTRY_CAP]
        if len(priority) + len(rest) > HANDLE_ENTRY_CAP:
            truncated = True
        if truncated:
            vollog.warning("Glasshouse PID %d handle table truncated at %d kept entries (%d pipe-shaped file handles retained first); transport evidence incomplete",
                           pid, len(rows), len(priority))
        if time_boxed:
            vollog.warning("Glasshouse PID %d handle walk time-boxed after %.1fs (%d kept rows); transport evidence incomplete",
                           pid, time_budget, len(rows))
        if truncated or time_boxed:
            try:
                self._incomplete_walks.add(pid)
            except Exception:
                pass
        return rows

    @staticmethod
    def _transport_walk_rows(process_rows, by_pid, children, scope):
        """Choose which processes deserve a handle-table walk.

        Handle walks are the expensive part of transport resolution, so they
        run after the cheap classification and only for plausible link ends:
        a pre-classified candidate, a browser/runtime-shaped process (name or
        command line), or the parent of a browser.  On a real dump this
        replaces hundreds of kernel walks with a handful; each walk is also
        time-boxed separately.  By design a renamed, unrelated binary whose
        only evidence is a shared pipe handle is outside this scope.
        """
        def _image_names(name, command):
            image = (name or "").lower().rsplit("\\", 1)[-1]
            return image, image_from_command(command)

        browser_parent_pids = set()
        for _proc, _pid, name, command, parent_pid in process_rows:
            image, cmd_image = _image_names(name, command)
            if (image in BROWSER_NAMES or cmd_image in BROWSER_NAMES) and parent_pid is not None:
                browser_parent_pids.add(parent_pid)
        rows, walked = [], set()
        for proc, pid, name, command, parent_pid in process_rows:
            if pid in walked:
                continue
            image, cmd_image = _image_names(name, command)
            link_shaped = (image in BROWSER_NAMES or cmd_image in BROWSER_NAMES
                           or image in RUNTIME_NAMES or cmd_image in RUNTIME_NAMES)
            parent = by_pid.get(parent_pid)
            parent_name, parent_command = (parent[2], parent[3]) if parent else (None, "")
            pre = classify_process(name, command, scope, parent_name, parent_command,
                                   child_signals=derive_child_signals(children.get(pid, [])),
                                   kernel_signals=None)
            # "Marked uncertain" means uncertain with real evidence (markers,
            # debug arguments, parent/child signals) — the evidence-free
            # no_role_evidence bucket is every unrelated service on a real
            # dump and is exactly the hundreds-of-walks case being removed.
            uncertain_marked = (pre.role == "uncertain" and "no_role_evidence" not in pre.evidence)
            if pre.selected or uncertain_marked or link_shaped or pid in browser_parent_pids:
                walked.add(pid)
                rows.append((proc, pid, name, command, parent_pid))
        return rows

    def _resolve_transports(self, process_rows, deadline=None):
        """Match handle tables across processes into debug-transport evidence.

        Returns (matches, signals_by_pid); the match rows carry the
        handle-level claim ('PID 4412 holds handle 0x1c to the browser's
        debug pipe') that netscan's port-level view cannot.  The walk honours
        a monotonic deadline (``--handle-walk-timeout`` seconds by default):
        on expiry the remaining candidate walks are skipped with a warning,
        and affected rows are later flagged ``handle_walk_partial`` rather
        than the run failing.
        """
        if deadline is None:
            timeout = float(getattr(self, "_handle_walk_timeout", 20.0))
            deadline = time.monotonic() + timeout if timeout > 0 else float("inf")
        self._incomplete_walks = set()
        self._handle_walk_budget_expired = False
        holds, names, browser_like, pipe_pids = {}, {}, set(), set()
        for index, (proc, pid, name, command, _parent) in enumerate(process_rows):
            now = time.monotonic()
            if now >= deadline:
                skipped = [row[1] for row in process_rows[index:]]
                self._incomplete_walks.update(skipped)
                self._handle_walk_budget_expired = True
                vollog.warning("Glasshouse handle-walk-timeout expired; %d candidate walk(s) skipped (affected rows carry handle_walk_partial)",
                               len(skipped))
                break
            # One pathological table must not consume the whole budget: each
            # walk gets at most half of what remains, capped at 30 s.
            per_process = (HANDLE_WALK_SECONDS if deadline == float("inf")
                           else max(1.0, min(_PER_PROCESS_HANDLE_SECONDS, (deadline - now) / 2.0)))
            names[pid] = name
            cmd_image = image_from_command(command)
            if name in BROWSER_NAMES or cmd_image in BROWSER_NAMES:
                browser_like.add(pid)
            cmd = (command or "").lower()
            if ("--remote-debugging-pipe" in cmd or "-juggler-pipe" in cmd
                    or "--inspector-pipe" in cmd):
                pipe_pids.add(pid)
            holds[pid] = self._read_handles(proc, pid, time_budget=per_process)
        matches = match_transports(holds, browser_like, names, pipe_pids)
        signals = {}
        for match in matches:
            for ref in match.refs:
                bucket = signals.setdefault(ref.pid, [])
                for flag in match.flags:
                    if flag not in bucket:
                        bucket.append(flag)
        return matches, signals

    def _scan_process(self, proc, pid, process_name):
        try:
            layer_name = proc.add_process_layer()
        except Exception as exc:
            try:
                parent_name = proc.vol.layer_name
                parent_type = type(self.context.layers[parent_name]).__name__
            except Exception:
                parent_name, parent_type = "unknown", "unknown"
            origin = getattr(self, "_proc_origins", {}).get(pid, "unknown")
            vollog.warning("Glasshouse PID %d scan skipped: add_process_layer failed (%s); source=%s parent_layer=%s parent_type=%s; unreadable_bytes=unknown",
                           pid, type(exc).__name__, origin, parent_name, parent_type)
            return [], {}
        if layer_name is None:
            # add_process_layer returns None (not an exception) for invalid
            # address ranges — calling layers[None] would crash the scan.
            vollog.warning("Glasshouse PID %d scan skipped: add_process_layer returned no layer (invalid or unreadable address range); unreadable_bytes=unknown",
                           pid)
            return [], {}
        try:
            layer = self.context.layers[layer_name]
        except Exception as exc:
            vollog.warning("Glasshouse PID %d scan skipped: process layer %r unavailable (%s); unreadable_bytes=unknown",
                           pid, layer_name, type(exc).__name__)
            return [], {}
        try:
            vad_root = proc.get_vad_root()
            vad_iter = iter(vad_root.traverse())
        except Exception as exc:
            vollog.warning("Glasshouse PID %d scan skipped: VAD traversal unavailable (%s); unreadable_bytes=unknown",
                           pid, type(exc).__name__)
            return [], {}
        # Pool-scanned residue can point at a DirectoryTableBase the kernel has
        # since reused, which silently hands a dead process the new process's
        # VADs.  Refuse a ghost whose ranges are not in user space.
        user_space_limit = _user_space_limit(self.context, layer_name)
        if getattr(self, "_proc_origins", {}).get(pid) == "psscan":
            probe = []
            try:
                for index, vad in enumerate(vad_iter):
                    probe.append(int(vad.get_start()))
                    if index >= 7:
                        break
            except Exception:
                probe = probe or []
            vad_iter = iter(vad_root.traverse()) if probe else vad_iter
            if probe and min(probe) >= user_space_limit:
                vollog.warning("Glasshouse PID %d (%s) skipped: pool-scanned process VADs are outside user space "
                               "(likely DirectoryTableBase reuse); not scanned and not treated as absence of evidence",
                               pid, process_name)
                return [], {}
        kernel = self.context.modules[self.config["kernel"]]
        try:
            protect_values = vadinfo.VadInfo.protect_values(self.context, layer_name, kernel.symbol_table_name)
            winnt_protections = vadinfo.winnt_protections
        except Exception:
            protect_values, winnt_protections = None, None
        regions = []
        script_maps = {}
        vad_errors = 0
        vad_error_bytes = 0
        vad_error_unknown_sizes = 0
        unmapped_bytes = 0
        reserved_uncommitted = 0
        commit_charge_bytes = 0
        commit_unknown_vads = 0
        while True:
            try:
                vad = next(vad_iter)
            except StopIteration:
                break
            except Exception as exc:
                vollog.warning("Glasshouse PID %d VAD enumeration stopped (%s); remaining_vad_bytes=unknown",
                               pid, type(exc).__name__)
                break
            try:
                start, size, private = int(vad.get_start()), int(vad.get_size()), bool(vad.get_private_memory())
                try:
                    path = str(vad.get_file_name())
                except Exception:
                    path = ""
                # Script-shaped file-backed VADs: the path here is the
                # section-object walk (VAD -> _CONTROL_AREA -> _FILE_OBJECT ->
                # FileName), not a heap string — collected for the
                # VAD.mapped_script rows (driver script + launch chain).
                if path and path.lower().endswith(_SCRIPT_EXTENSIONS):
                    script_maps.setdefault(path, start)
                protection = ""
                if protect_values is not None:
                    try:
                        protection = str(vad.get_protection(protect_values, winnt_protections))
                    except Exception:
                        protection = ""
            except Exception:
                vad_errors += 1
                try:
                    skipped_size = int(vad.get_size())
                    if skipped_size > 0:
                        vad_error_bytes += skipped_size
                    else:
                        vad_error_unknown_sizes += 1
                except Exception:
                    vad_error_unknown_sizes += 1
                continue
            # VAD commit charge is an aggregate, not a page map. Preserve it
            # separately; do not divide scanned bytes by it or infer which
            # individual gaps were committed.
            vad_charge = None
            if private or self.config.get("include_shared", False):
                try:
                    charge = int(vad.get_commit_charge()) * 4096
                    if not 0 <= charge <= size:
                        raise ValueError("invalid VAD commit charge")
                    commit_charge_bytes += charge
                    vad_charge = charge
                except Exception:
                    commit_unknown_vads += 1
            mem_commit = None
            for flag_path in ("u.VadFlags.MemCommit", "u1.VadFlags1.MemCommit"):
                try:
                    flag = vad
                    for attr in flag_path.split("."):
                        flag = getattr(flag, attr)
                    mem_commit = int(flag)
                    break
                except Exception:
                    continue
            # Scan only mapped ranges: layer.read(..., pad=True) would
            # zero-fill unmapped and paged-out pages and count them as
            # scanned (huge reserved VADs could waste gigabytes on padding).
            # Unreadable pages are reported as unreadable, never as absent:
            # they may live in the pagefile or compressed store.
            segments = None
            try:
                segments = [(int(sub_offset), int(sub_length))
                            for sub_offset, sub_length, _mapped, _mapped_length, _layer
                            in layer.mapping(start, size, ignore_errors=True)]
            except Exception:
                segments = None
            if segments is None:
                segments = [(start, size)]
            covered = 0
            for seg_start, seg_length in segments:
                if seg_length <= 0:
                    continue
                regions.append(Region(seg_start, seg_length, private, path, protection))
                covered += seg_length
            if covered < size:
                gap = size - covered
                # A zero commit charge proves nothing in the VAD is committed,
                # so its unmapped gap is reserved-but-uncommitted address space
                # (e.g. Chromium V8 sandbox reservations): it cannot hold data
                # and is reported separately, never as unreadable bytes.  With
                # a nonzero charge, at least size-charge bytes of the VAD are
                # uncommitted, so that part of the gap is certainly reserve and
                # only the remainder stays unclassified.  A gap with an unknown
                # charge is reserved only when the VAD's MemCommit flag is
                # clear; otherwise it stays unclassified, never assumed zero.
                if vad_charge == 0 or (vad_charge is None and mem_commit == 0):
                    reserved_uncommitted += gap
                elif vad_charge:
                    reserve_part = min(gap, size - vad_charge)
                    reserved_uncommitted += reserve_part
                    unmapped_bytes += gap - reserve_part
                else:
                    unmapped_bytes += gap
        if vad_errors:
            vollog.warning(
                "Glasshouse PID %d skipped VADs for unreadable metadata: count=%d known_bytes=%d unknown_size_count=%d",
                pid, vad_errors, vad_error_bytes, vad_error_unknown_sizes,
            )
        max_region = max(1, int(self.config.get("max-region-mb", 512))) * 1024 * 1024
        max_scan = max(0, int(self.config.get("max-scan-mb", 2048))) * 1024 * 1024
        scanner = MemoryScanner(lambda off, length: layer.read(off, length, pad=False), regions,
                                max_region=max_region, max_scan=max_scan,
                                include_shared=self.config.get("include-shared", False),
                                redact=not self.config.get("no-redact", False), all_calls=self.config.get("all-calls", False))
        hits = list(scanner.scan())
        stats = scanner.stats
        self._scanner_anchor_budget = scanner.anchor_budget
        stats["bytes_unmapped"] = unmapped_bytes
        stats["bytes_reserved_uncommitted"] = reserved_uncommitted
        stats["vad_commit_charge_bytes"] = commit_charge_bytes
        stats["vad_commit_unknown_vads"] = commit_unknown_vads
        # Scan-coverage accounting: read failures are already classified by
        # page-state reason (paged-out/transition/demand-zero/unmapped); VAD
        # ranges the layer would not map are unmapped too.
        by_reason = dict(stats.get("bytes_unreadable_by_reason") or {})
        by_reason["mapping_gap_unknown"] = by_reason.get("mapping_gap_unknown", 0) + unmapped_bytes
        stats["bytes_unreadable_by_reason"] = by_reason
        stats["script_maps"] = [(start, path) for path, start in script_maps.items()]
        if getattr(self, "_coverage_stats", None) is None:
            self._coverage_stats = []
        self._coverage_stats.append(stats)
        read_bytes = lambda off, length: layer.read(off, length, pad=False)
        canary = getattr(self, "_canary", None)
        if canary is not None:
            try:
                matches = canary.scan_regions(read_bytes, regions, max_bytes=max_scan)
            except Exception as exc:
                vollog.warning("Glasshouse PID %d canary scan failed (%s)", pid, type(exc).__name__)
                matches = []
            for offset, length, digest, encoding, region in matches:
                hits.append(Hit(offset, Action(
                    "canary", "match", "canary.match", Kind.OTHER,
                    target=f"form_len={length}",
                    detail=f"salted_sha256={digest}; encoding={encoding}",
                    risk=Risk.LOW, flags=["canary_match"], confidence=1.0,
                ), region))
            if matches:
                vollog.info("Glasshouse PID %d (%s) canary matches: %d (digests only; salt for verification is logged once per run)",
                            pid, process_name, len(matches))
        triage = getattr(self, "_yara", None)
        if triage is not None:
            try:
                triage_hits = triage.triage_regions(read_bytes, regions, max_bytes=max_scan)
            except Exception as exc:
                vollog.warning("Glasshouse PID %d yara triage failed (%s)", pid, type(exc).__name__)
                triage_hits = []
            triage_regions = {region.start for _offset, _rule, region in triage_hits}
            for offset, rule, region in triage_hits:
                hits.append(Hit(offset, Action(
                    "yara", "triage", "yara.content_triage", Kind.OTHER,
                    target=rule,
                    detail=YARA_TRIAGE_LABEL,
                    risk=Risk.INFO, flags=["yara_triage", "triage_only_not_evidence"], confidence=0.5,
                ), region))
            for hit in hits:
                if hit.region is not None and hit.region.start in triage_regions and hit.action.framework != "yara":
                    hit.action.add_flag("yara_content_corroborated")
            if triage.errors:
                vollog.warning("Glasshouse PID %d (%s) yara triage failures: %d (a failed scan is not 'no hits')",
                               pid, process_name, triage.errors)
            if triage_hits or triage.errors:
                vollog.info("Glasshouse PID %d (%s) yara content-triage: hits=%d errors=%d (triage only)",
                            pid, process_name, len(triage_hits), triage.errors)
        stats["yara_triage_hits"] = len([h for h in hits if "yara_triage" in h.action.flags])
        stats["yara_triage_errors"] = getattr(getattr(self, "_yara", None), "errors", 0)
        if unmapped_bytes:
            vollog.warning(
                "Glasshouse PID %d (%s) unclassified mapping-gap bytes (unmapped/paged-out without swap; may include reserved space): %d",
                pid, process_name, unmapped_bytes,
            )
        if reserved_uncommitted:
            vollog.info(
                "Glasshouse PID %d (%s) reserved-but-uncommitted address space (cannot contain data, not counted as unreadable): %d",
                pid, process_name, reserved_uncommitted,
            )
        if stats.get("anchor_limit_reached"):
            vollog.warning(
                "Glasshouse PID %d (%s) anchor budget: per_parser_budget=%d truncated_regions=%d dropped_anchors=%s unparsed_bytes=%d resume_offsets=%s (a negative result is not proof of absence)",
                pid, process_name, getattr(self, "_scanner_anchor_budget", 1024), stats["truncated_regions"],
                {name: count for name, count in stats.get("anchors_dropped_by_parser", {}).items() if count},
                stats["bytes_unscanned_after_anchor_budget"],
                [hex(offset) for offset in stats["resume_offsets"][:4]],
            )
        if any(stats[key] for key in ("regions_over_max_region", "regions_skipped_invalid", "bytes_skipped_shared", "bytes_skipped_over_budget", "bytes_read_errors", "bytes_empty_reads", "finder_errors", "parser_errors")):
            vollog.warning(
                "Glasshouse PID %d (%s) scan bytes: scanned=%d skipped_shared_bytes=%d skipped_budget_bytes=%d skipped_invalid_regions=%d invalid_region_bytes=%d read_error_bytes=%d empty_read_bytes=%d finder_errors=%d parser_errors=%d (large_vads=%d)",
                pid, process_name, stats["bytes_scanned"], stats["bytes_skipped_shared"],
                stats["bytes_skipped_over_budget"], stats["regions_skipped_invalid"], stats["bytes_skipped_invalid"],
                stats["bytes_read_errors"], stats["bytes_empty_reads"], stats["finder_errors"],
                stats["parser_errors"], stats["regions_over_max_region"],
            )
        return hits, stats

    def run(self):
        if self.config.get("no-redact", False) and not self.config.get("confirm-no-redact", False):
            # A confirmation prompt would hang non-interactive runs, so the
            # loud confirmation is a second explicit flag: --no-redact alone
            # refuses to run.  Redaction is the default and the safe path.
            raise ValueError(
                "Glasshouse refuses --no-redact without --confirm-no-redact: unredacted output can "
                "expose passwords, cookies, and personal data recovered from the image. Drop "
                "--no-redact (redaction is on by default), or pass --confirm-no-redact to confirm "
                "this is an isolated lab and the output will be treated as sensitive evidence.")
        columns = [(name, kind) for name, kind in (("PID", int), ("Process", str), ("Role", str), ("Role evidence", str), ("Time (ms)", int), ("Framework", str), ("Action", str), ("Method", str), ("Target", str), ("Detail", str), ("Risk", str), ("Flags", str), ("Count", int), ("Offset", format_hints.Hex))]
        def generate():
            # Integer options parse once, up front: a bad value names the
            # offending option and falls back to its default instead of
            # killing a run that is already minutes into memory reads.
            options = {}
            for option, default in (("rule-span-mb", 16), ("handle-walk-timeout", HANDLE_WALK_SECONDS)):
                try:
                    options[option] = max(0, int(self.config.get(option, default)))
                except (TypeError, ValueError):
                    vollog.error("Glasshouse option %s must be an integer; using default %d", option, default)
                    options[option] = default
            self._handle_walk_timeout = float(options["handle-walk-timeout"])
            self._coverage_stats = []
            capture_ms = None
            raw_capture = self.config.get("image-capture-time")
            if raw_capture:
                text = str(raw_capture).strip()
                try:
                    capture_ms = float(text)
                except ValueError:
                    try:
                        capture_ms = datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp() * 1000.0
                    except ValueError:
                        vollog.warning("Glasshouse image-capture-time %r is not ISO-8601 or epoch ms; rows without wall-clock times fall back to process create times only",
                                       raw_capture)
            all_records = []
            evidence_records = []
            collected = []
            canary = None
            canary_path = self.config.get("canary-file")
            if canary_path:
                try:
                    salt_hex = self.config.get("canary-salt") or ""
                    salt = bytes.fromhex(salt_hex) if salt_hex else None
                    canary = CanaryMatcher.from_file(canary_path, salt=salt)
                    # The salt is not secret: it lets anyone holding the
                    # canary file re-derive the digests and verify a report.
                    # Use a high-entropy canary: for a guessable one the
                    # published salt+digests allow offline dictionary attacks.
                    vollog.info("Glasshouse canary verification: forms=%d salt_hex=%s (plaintext never written; canary must be high-entropy)",
                                len(canary.forms), canary.salt_hex)
                    if canary.dropped_short or canary.dropped_over_cap:
                        vollog.warning("Glasshouse canary forms dropped: too_short=%d over_cap=%d (dropped forms match nothing)",
                                       canary.dropped_short, canary.dropped_over_cap)
                except (OSError, ValueError) as exc:
                    vollog.error("Glasshouse could not load canary file (%s); canary matching skipped", type(exc).__name__)
            self._canary = canary
            yara_path = self.config.get("yara-file")
            if yara_path:
                try:
                    self._yara = YaraTriage.from_file(yara_path)
                except (OSError, RuntimeError) as exc:
                    vollog.error("Glasshouse could not load yara rules (%s); content triage skipped", type(exc).__name__)
                    self._yara = None
            else:
                self._yara = None
            candidates = list(self._candidates())
            diagnostics = getattr(self, "_candidate_diagnostics", [])
            if self.config.get("list-processes", False):
                for item in diagnostics:
                    all_records.append({"pid": item["pid"], "process": item["name"], "role": item["role"],
                        "role_evidence": item["evidence"], "selected": item["selected"], "time": None,
                        "framework": "glasshouse", "source": "candidate-selection", "action": "process",
                        "method": "process.classification", "target": "",
                        "detail": "selected=" + str(item["selected"]).lower()
                                  + ("; " + item["reason"] if item.get("reason") else ""),
                        "risk": "info", "flags": [], "count": 1, "offset": None, "confidence": 1.0})
                if not candidates:
                    scope = self.config.get("scope", "auto")
                    total = getattr(self, "_candidate_total", len(diagnostics))
                    tally = Counter(reason for item in diagnostics if not item["selected"] for reason in (item["evidence"] or ["no_evidence"]))
                    reason_tally = Counter(item.get("reason") or "no_evidence" for item in diagnostics if not item["selected"])
                    vollog.warning("Glasshouse no candidates: scope=%s total_processes=%d cmdline_unavailable=0 reasons=%s exclusion_reasons=%s",
                                   scope, total, dict(tally), dict(reason_tally))
                    all_records.append({"pid": 0, "process": "(candidate selection)", "role": "coverage", "role_evidence": [],
                        "time": None, "framework": "glasshouse", "source": "candidate-selection", "action": "no_candidates",
                        "method": "candidate_selection.empty", "target": "", "detail": f"scope={scope}; total_processes={total}",
                        "risk": "info", "flags": ["scan_incomplete"], "count": 1, "offset": None,
                        "scope": scope, "total_processes": total, "cmdline_unavailable": 0, "rejected_reasons": dict(tally),
                        "processes": sorted(diagnostics, key=lambda item: item["pid"], reverse=True)[:10]})
                jsonl_path = self.config.get("jsonl")
                if jsonl_path:
                    with open(jsonl_path, "w", encoding="utf-8") as output:
                        for row in all_records:
                            created = (getattr(self, "_proc_meta", {}).get(row["pid"]) or (None, None, None))[2]
                            row.update(timesketch_fields(row, fallback_when=created if created is not None else capture_ms,
                                fallback_desc=("process create time used as fallback; no wall-clock time recovered from the record" if created is not None else
                                               "image capture time used as fallback; no wall-clock time recovered from the record")))
                            output.write(json.dumps(row, ensure_ascii=False, default=str) + "\n")
                for row in all_records:
                    yield (0, (row["pid"], row["process"], row["role"], ",".join(row["role_evidence"]),
                        renderers.NotApplicableValue(), row["framework"], row["action"], row["method"], "", row["detail"],
                        row["risk"], "", 1, renderers.NotApplicableValue()))
                return
            if not candidates:
                rejected = [item for item in diagnostics if not item["selected"]]
                tally = Counter(reason for item in rejected for reason in (item["evidence"] or ["no_evidence"]))
                reason_tally = Counter(item.get("reason") or "no_evidence" for item in rejected)
                scope = self.config.get("scope", "auto")
                total = getattr(self, "_candidate_total", len(diagnostics))
                missing = getattr(self, "_cmdline_unavailable", 0)
                vollog.warning("Glasshouse no candidates: scope=%s total_processes=%d cmdline_unavailable=%d reasons=%s exclusion_reasons=%s",
                               scope, total, missing, dict(tally), dict(reason_tally))
                all_records.append({"pid": 0, "process": "(candidate selection)", "role": "coverage", "role_evidence": [],
                    "time": None, "framework": "glasshouse", "source": "candidate-selection", "action": "no_candidates",
                    "method": "candidate_selection.empty", "target": "", "risk": "info", "flags": ["scan_incomplete"],
                    "detail": f"scope={scope}; total_processes={total}; cmdline_unavailable={missing}; reasons={dict(tally)}",
                    "scope": scope, "total_processes": total, "cmdline_unavailable": missing,
                    "rejected_reasons": dict(tally), "processes": sorted(diagnostics, key=lambda item: item["pid"], reverse=True)[:10],
                    "count": 1, "offset": None, "session": "", "message_id": None, "confidence": 1.0})
            if self.config.get("stats", False):
                vollog.info("Glasshouse candidate stats: total_processes=%d selected=%d cmdline_unavailable=%d",
                    getattr(self, "_candidate_total", len(diagnostics)), len(candidates), getattr(self, "_cmdline_unavailable", 0))
            cve_summary = None
            if self.config.get("cve-context", False):
                from .parsers.cve_context import context_for_inventory
                inventory = []
                for proc, pid, name, _command, role, _evidence in candidates:
                    if name.lower() == "chrome.exe":
                        version = _read_process_pe_version(self.context, self.config_path, proc, name)
                        inventory.append({"component": "chrome", "pid": pid, "version": version,
                                          "basis": "process_image_pe_version"})
                    elif role == "browser":
                        inventory.append({"component": name.lower(), "pid": pid, "version": None, "basis": "unsupported_browser"})
                cve_summary = context_for_inventory(inventory, capture_ms)
                detail = (f"Offline snapshot {cve_summary['snapshot_date']} sha256={cve_summary['snapshot_sha256']}; "
                          f"{len(cve_summary['comparisons'])} release comparisons; "
                          f"{len(cve_summary['unknown_components'])} unknown components; not a clean verdict")
                all_records.append({"pid": 0, "process": "(advisory context)", "role": "coverage", "role_evidence": [],
                    "time": None, "framework": "glasshouse", "source": "cve-snapshot", "action": "advisory_context",
                    "method": "cve.context", "target": "", "detail": detail, "risk": "info", "flags": ["context_only_not_exploitation"],
                    "count": 1, "offset": None, "session": "", "message_id": None, "confidence": 1.0, "cve_context": cve_summary})
            browser_pids = {pid: (name, command) for _proc, pid, name, command, role, _evidence in candidates if role == "browser"}
            process_info = {pid: (name, command, role, evidence) for _proc, pid, name, command, role, evidence in candidates}
            # Per-process create times: the Timesketch datetime fallback for
            # rows whose records carry no wall-clock time (the importer
            # requires datetime on every row).
            create_ms_by_pid = {}
            for _proc, pid, *_rest in candidates:
                try:
                    create_ms_by_pid[pid] = _proc.get_create_time().timestamp() * 1000.0
                except Exception:
                    pass
            stats_totals = {key: {"cdp": 0, "playwright": 0, "mcp": 0, "bidi": 0, "pw_lifecycle": 0, "responses": 0}
                            for key in ("candidate_anchors", "anchors_dropped_by_parser", "rejected_candidates", "hits_by_parser", "finder_errors_by_parser")}
            parser_exceptions = 0
            triage_hits_total = 0
            triage_errors_total = 0
            transport_errors = []
            script_maps_by_pid = {}
            token_ctx_by_pid = {}
            for proc, pid, name, command, role, role_evidence in candidates:
                hits, scan_stats = self._scan_process(proc, pid, name)
                if scan_stats.get("script_maps"):
                    script_maps_by_pid[pid] = scan_stats["script_maps"]
                token_ctx_by_pid[pid] = _token_context(proc)
                for key in stats_totals:
                    for parser_name, value in scan_stats.get(key, {}).items():
                        stats_totals[key][parser_name] = stats_totals[key].get(parser_name, 0) + value
                parser_exceptions += scan_stats.get("parser_errors", 0)
                triage_hits_total += scan_stats.get("yara_triage_hits", 0)
                triage_errors_total += scan_stats.get("yara_triage_errors", 0)
                # Evidence for the rules keeps every recovered offset: the
                # default aggregation hides duplicate offsets and a real
                # co-location can disappear with them.  Every hit is kept —
                # an unexpected Action shape is flagged, never fatal.
                for hit in hits:
                    if re.search(r"--type(?:=|\s+)renderer(?:\s|$)", command or "", re.I):
                        _demote_renderer_content(hit.action)
                    try:
                        self._annotate_hit(hit, jit_expected=_jit_expected(role, name))
                    except Exception as exc:
                        try:
                            hit.action.add_flag("annotate_error")
                        except Exception:
                            pass
                        vollog.warning("Glasshouse hit annotation failed (%s); hit kept", type(exc).__name__)
                    try:
                        if "renderer_content_may_be_untrusted" not in hit.action.flags:
                            evidence_records.append(EvidenceRecord(pid, name, hit.offset, hit.action, hit.region))
                    except Exception as exc:
                        vollog.warning("Glasshouse hit kept out of rule evidence (%s)", type(exc).__name__)
                collected.append((pid, name, role, role_evidence, hits))
            # Pair recovered responses with their commands before building
            # rows: attempts without outcomes must not read as successes.
            # Each rule call is guarded: one unexpected Action shape must not
            # kill the scan after the expensive part is already done.
            # Pair only where a handle walk proved a TWO-SIDED debug pipe:
            # a bare matching message id is not a transport, and a one-sided
            # handle (peer not recovered) does not name one either.
            trusted_pairs = _trusted_transport_pairs(getattr(self, "_transport_matches", ()))
            self._pairing_trusted_pairs = trusted_pairs
            try:
                pair_responses(evidence_records, trusted_pairs=trusted_pairs)
            except Exception as exc:
                vollog.warning("Glasshouse response pairing skipped (%s)", type(exc).__name__)
            try:
                correlate_agent_intent(evidence_records)
            except Exception as exc:
                vollog.warning("Glasshouse agent-intent correlation skipped (%s)", type(exc).__name__)
            for pid, name, role, role_evidence, hits in collected:
                offsets_by_key = {}
                for hit in hits:
                    try:
                        offsets_by_key.setdefault(hit.action.key(), []).append(hit.offset)
                    except Exception:
                        continue
                try:
                    grouped = aggregate_hits(hits, self.config.get("all-hits", False))
                except Exception as exc:
                    vollog.warning("Glasshouse hit aggregation skipped (%s); emitting one row per hit", type(exc).__name__)
                    grouped = [(hit, 1) for hit in hits]
                for hit, count in grouped:
                    try:
                        action = hit.action
                        if action.direction == "response":
                            continue
                        region = hit.region
                        record = {"pid": pid, "process": name, "role": role, "role_evidence": role_evidence, "time": action.timestamp_ms, "framework": action.framework,
                                  "action": action.kind.value, "method": action.method, "target": action.target, "detail": action.detail,
                                  "risk": action.risk.value, "flags": action.flags, "count": count, "offset": hit.offset,
                                  "offsets": offsets_by_key.get(action.key(), [hit.offset]),
                                  "region": ({"start": region.start, "size": region.size, "private": region.private,
                                              "path": region.path, "protection": region.protection} if region is not None else None),
                                  "session": action.session, "message_id": action.message_id, "source": action.source,
                                  "outcome": action.outcome, "confidence": action.confidence,
                                  "corroboration": []}
                        all_records.append(record)
                    except Exception as exc:
                        vollog.warning("Glasshouse skipped a record with unexpected Action shape (%s); remaining rows unaffected",
                                       type(exc).__name__)
            if self.config.get("stats", False):
                for parser_name in sorted(stats_totals["candidate_anchors"]):
                    vollog.info(
                        "Glasshouse stats %s: candidate_anchors=%d anchors_dropped=%d finder_failures=%d parser_rejections=%d hits=%d parser_exceptions=%d",
                        parser_name, stats_totals["candidate_anchors"].get(parser_name, 0),
                        stats_totals["anchors_dropped_by_parser"].get(parser_name, 0),
                        stats_totals["finder_errors_by_parser"].get(parser_name, 0),
                        stats_totals["rejected_candidates"].get(parser_name, 0),
                        stats_totals["hits_by_parser"].get(parser_name, 0), parser_exceptions,
                    )
                vollog.info("Glasshouse stats yara triage: hits=%d errors=%d (triage only)",
                            triage_hits_total, triage_errors_total)
                vollog.info("Glasshouse stats transports: row_errors=%d (transport_row_errors; malformed matches skipped, run continued)",
                            len(transport_errors))
                vollog.info("Glasshouse stats pairing: trusted_pairs=%s (response pairing only where a two-sided handle match proved the debug pipe)",
                            sorted(getattr(self, "_pairing_trusted_pairs", ())))
                if getattr(self, "_network_service_ports", None):
                    vollog.info("Glasshouse stats network: skipped_service_ports=%s (browser service listeners, not debug endpoints)",
                                self._network_service_ports)
                mib = 1024 * 1024
                coverage = coverage_summary(getattr(self, "_coverage_stats", ()))
                reasons = ", ".join(
                    f"{name}={count / mib:.1f} MiB"
                    for name, count in sorted(coverage["by_reason"].items())
                ) or "no unreadable pages"
                vollog.info("Glasshouse stats coverage: scanned %.1f MiB; %.1f MiB unreadable (%s)",
                            coverage["scanned"] / mib, coverage["unreadable"] / mib, reasons)
            for record in handle_transport_rows(getattr(self, "_transport_matches", []),
                                                getattr(self, "_transport_names", {}),
                                                incomplete_pids=getattr(self, "_incomplete_walks", ()),
                                                errors=transport_errors,
                                                walk_partial=bool(getattr(self, "_handle_walk_budget_expired", False))):
                all_records.append(record)
            if not self.config.get("skip-net", False):
                # Resolve the network layer up front (cached across the
                # loopback-selection probe and the correlation pass), so a
                # skipped network layer is recorded even when the scan finds
                # nothing else.
                _fetch_netscan_objects(self)
            if not self.config.get("skip-net", False) and getattr(self, "_network_layer_skipped", None):
                # Network layer skipped, reason recorded: XP-era images raise
                # NotImplementedError from netscan; symbol-table mismatches
                # fail differently.  Either way the run continues and the row
                # makes the gap explicit instead of silent.
                all_records.append({"pid": 0, "process": "(network layer)", "role": "coverage",
                    "role_evidence": ["netscan_unavailable"], "time": None,
                    "framework": "glasshouse", "action": "network_layer_skipped",
                    "method": "netscan.skipped", "target": "",
                    "detail": self._network_layer_skipped, "risk": Risk.INFO.value,
                    "flags": ["network_layer_skipped", "scan_incomplete"], "count": 1, "offset": None,
                    "session": "", "message_id": None, "source": "netscan", "confidence": 1.0,
                    "corroboration": []})
            if candidates and not self.config.get("skip-net", False):
                for pid, name, action in self._network_actions(browser_pids, process_info):
                    all_records.append({"pid": pid, "process": name, "role": "network", "role_evidence": ["netscan_debug_port_match"], "time": None,
                        "framework": action.framework, "action": action.kind.value, "method": action.method,
                        "target": action.target, "detail": action.detail, "risk": action.risk.value,
                        "flags": action.flags, "count": 1, "offset": None, "session": "",
                        "message_id": None, "source": "netscan", "confidence": action.confidence,
                        "corroboration": []})
            # Driver-script rows: path joins are section-object backed
            # (VAD -> _CONTROL_AREA -> _FILE_OBJECT -> FileName); the launch
            # chain comes from _EPROCESS.CreateTime and the parent pointer.
            no_redact = bool(self.config.get("no-redact", False))
            proc_meta = getattr(self, "_proc_meta", {}) or {}
            for proc, pid, name, command, role, role_evidence in candidates:
                maps = script_maps_by_pid.get(pid) or []
                if not maps:
                    continue
                meta = proc_meta.get(pid) or (name, None, None)
                parent_pid = meta[1]
                parent_meta = proc_meta.get(parent_pid) if parent_pid is not None else None
                created_iso = None
                if meta[2]:
                    try:
                        created_iso = datetime.fromtimestamp(meta[2] / 1000, tz=timezone.utc).isoformat()
                    except Exception:
                        created_iso = None
                parent_delta_s = None
                if parent_meta and parent_meta[2] and meta[2]:
                    parent_delta_s = (meta[2] - parent_meta[2]) / 1000.0
                token = token_ctx_by_pid.get(pid) or {}
                for start, path in maps:
                    detail = script_mapping_detail(
                        redact_text(path, enabled=not no_redact), start,
                        token=token, created=created_iso, parent_pid=parent_pid,
                        parent_name=(parent_meta[0] if parent_meta else None),
                        parent_delta_s=parent_delta_s, role=role)
                    all_records.append({
                        "pid": pid, "process": name, "role": role,
                        "role_evidence": ["section_object_filename"], "time": None,
                        "framework": "glasshouse", "action": "observation",
                        "method": "VAD.mapped_script",
                        "target": redact_text(path, enabled=not no_redact)[:256],
                        "detail": detail, "risk": Risk.INFO.value,
                        "flags": ["kernel_section_object", "script_file_mapped"],
                        "count": 1, "offset": None, "session": "",
                        "message_id": None, "source": "vad-control-area",
                        "confidence": 0.8, "corroboration": []})
            cov = coverage_record(getattr(self, "_coverage_stats", ()))
            if cov is not None:
                all_records.append({
                    "pid": 0, "process": "(scan coverage)", "role": "coverage",
                    "role_evidence": ["scan_coverage_accounting"], "time": None,
                    "framework": "glasshouse", "action": "coverage",
                    "method": "coverage.summary", "target": "",
                    "detail": cov["detail"], "risk": Risk.INFO.value,
                    "flags": ["scan_coverage"], "count": 1, "offset": None,
                    "session": "", "message_id": None, "source": "scan-coverage",
                    "confidence": 1.0, "corroboration": [],
                    "coverage": {"scanned_bytes": cov["scanned_bytes"],
                                 "unreadable_bytes": cov["unreadable_bytes"],
                                 "by_reason": cov["by_reason"],
                                 "vad_commit_charge_bytes": cov["vad_commit_charge_bytes"],
                                 "vad_commit_unknown_vads": cov["vad_commit_unknown_vads"],
                                 "truncated_regions": cov["truncated_regions"],
                                 "anchor_budget_exhausted": cov["anchor_budget_exhausted"],
                                 "bytes_unscanned_after_anchor_budget": cov["bytes_unscanned_after_anchor_budget"],
                                 "cve_snapshot_date": cve_summary["snapshot_date"] if cve_summary else None,
                                 "cve_snapshot_sha256": cve_summary["snapshot_sha256"] if cve_summary else None}})

            rule_span = options["rule-span-mb"] * 1024 * 1024
            findings = []
            try:
                findings = find_new_origin_after_sensitive(evidence_records)
            except Exception as exc:
                vollog.warning("Glasshouse new-origin rule skipped (%s); other rules still run",
                               type(exc).__name__)
            temporal_keys = {(item.pid, item.evidence_offsets) for item in findings}
            try:
                findings.extend(item for item in find_possible_sensitive_transfer(evidence_records, max_offset_span=rule_span)
                                if (item.pid, item.evidence_offsets) not in temporal_keys)
            except Exception as exc:
                vollog.warning("Glasshouse sensitive-transfer rule skipped (%s); other rules still ran",
                               type(exc).__name__)
            for finding in findings:
                offsets = list(finding.evidence_offsets)
                all_records.append({"pid": finding.pid, "process": finding.process, "role": "finding", "role_evidence": [finding.rule_id],
                    "time": finding.timestamp_ms, "framework": "glasshouse", "action": "finding", "method": finding.rule_id,
                    "target": "", "detail": f"evidence_offsets={offsets}; {finding.caveat}", "risk": finding.risk.value,
                    "flags": ["timestamp_ordered"] if finding.rule_id == "new_origin_after_sensitive" else ["co_located_not_temporal"],
                    "count": 1, "offset": min(offsets) if offsets else 0,
                    "session": "", "message_id": None, "source": "sequence-rules", "confidence": finding.confidence,
                    "evidence_offsets": offsets, "corroboration": []})
            # Link independent layers (kernel handle, socket, protocol, VAD,
            # canary) so corroboration is derived rather than hand-assigned.
            try:
                corroborated = attach_corroboration(all_records)
                if corroborated:
                    vollog.info("Glasshouse corroboration: %d record(s) backed by an independent layer", corroborated)
            except Exception as exc:
                vollog.warning("Glasshouse corroboration linking skipped (%s); records keep their own confidence",
                               type(exc).__name__)
            for record in all_records:
                created = create_ms_by_pid.get(record.get("pid"))
                record.update(timesketch_fields(record, fallback_when=created if created is not None else capture_ms,
                    fallback_desc=("process create time used as fallback; no wall-clock time recovered from the record" if created is not None else
                                   "image capture time used as fallback; no wall-clock time recovered from the record")))
            all_records.sort(key=lambda r: (r["time"] is None, r["time"] or 0, r["pid"], r["offset"] if r["offset"] is not None else -1))
            jsonl_path = self.config.get("jsonl")
            if jsonl_path:
                try:
                    with open(jsonl_path, "w", encoding="utf-8") as output:
                        if canary is not None:
                            header = {"source": "canary-verification", "salt_hex": canary.salt_hex,
                                      "forms": len(canary.forms), "note": "digests in this file are sha256(salt_hex + form_bytes)"}
                            header.update(timesketch_fields(header, fallback_when=capture_ms,
                                fallback_desc="image capture time used as fallback; no wall-clock time recovered from the record"))
                            output.write(json.dumps(header) + "\n")
                        for record in all_records:
                            payload = dict(record)
                            created = create_ms_by_pid.get(record.get("pid"))
                            payload.update(timesketch_fields(
                                record,
                                fallback_when=created if created is not None else capture_ms,
                                fallback_desc=("process create time used as fallback; no wall-clock time recovered from the record"
                                               if created is not None
                                               else "image capture time used as fallback; no wall-clock time recovered from the record")))
                            output.write(json.dumps(payload, ensure_ascii=False, default=str) + "\n")
                except (OSError, TypeError) as exc:
                    vollog.error("Glasshouse could not write JSONL output (%s)", type(exc).__name__)
                    yield (0, (0, "glasshouse", "error", "jsonl_output_failed", renderers.NotApplicableValue(), "", "jsonl_error", "", "", type(exc).__name__, "info", "output_error", 0, format_hints.Hex(0)))
            for index, row in enumerate(all_records):
                yield (0, (row["pid"], row["process"], row["role"], ",".join(row.get("role_evidence", [])),
                           row["time"] if row["time"] is not None else renderers.NotApplicableValue(), row["framework"], row["action"], row["method"],
                           row["target"][:256], row["detail"][:512], row["risk"], ",".join(row["flags"]), row["count"], renderers.NotApplicableValue() if row["offset"] is None else format_hints.Hex(row["offset"])))
                if self._progress_callback: self._progress_callback(int((index + 1) * 100 / max(1, len(all_records))), "Scanning browser control-plane artifacts")
        return renderers.TreeGrid(columns, generate())
