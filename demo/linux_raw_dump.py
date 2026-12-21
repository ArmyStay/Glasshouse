"""Run a local Playwright session, capture two Linux heaps, and scan them."""
from __future__ import annotations

import argparse
import gzip
import http.server
import json
import os
import re
import subprocess
import socketserver
import threading
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
import sys
sys.path.insert(0, str(ROOT / "plugins"))
from glasshouse.parsers.scan import MemoryScanner, Region  # noqa: E402

PAGE = b'''<!doctype html><meta charset="utf-8"><title>Glasshouse Linux Raw Demo</title>
<label for="note">Demo note</label><input id="note"><button id="save">Save</button>
<p id="result">ready</p><script>document.querySelector('#save').onclick=()=>{
document.querySelector('#result').textContent='Saved '+document.querySelector('#note').value};</script>'''

CDP_COMMANDS = (
    "Page.enable", "Runtime.enable", "Network.enable", "Runtime.evaluate",
    "Storage.getCookies", "Browser.getVersion", "Page.captureScreenshot", "Page.navigate",
)
PLAYWRIGHT_CALLS = (
    "Browser.newContext", "BrowserContext.newPage", "Page.goto", "Page.locator",
    "Locator.fill", "Locator.click", "Locator.innerText", "Page.title",
    "BrowserContext.addCookies", "BrowserContext.cookies", "BrowserContext.newCDPSession",
    "Page.screenshot", "BrowserContext.close",
)


class CanaryHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(PAGE)))
        self.end_headers()
        self.wfile.write(PAGE)

    def log_message(self, *_args):
        pass


class LocalServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def proc_info(pid: int):
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
        tail = stat[stat.rfind(")") + 2:].split()
        ppid = int(tail[1])
        cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace").strip()
        return ppid, cmdline
    except (OSError, ValueError, IndexError):
        return None


def descendants(root_pid: int):
    processes = {}
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        info = proc_info(int(entry.name))
        if info:
            processes[int(entry.name)] = info
    found, frontier = [], [root_pid]
    while frontier:
        parent = frontier.pop()
        for pid, (ppid, command) in processes.items():
            if ppid == parent and pid not in found:
                found.append(pid)
                frontier.append(pid)
    return [(pid, processes[pid][1]) for pid in found if pid in processes]


def target_processes(root_pid: int):
    children = descendants(root_pid)
    controller = next(((pid, cmd) for pid, cmd in children if "linux_raw_session.cjs" in cmd), None)
    browser = next(((pid, cmd) for pid, cmd in children
                    if "--type=" not in cmd and "chrome-headless-shell" in cmd.lower()), None)
    if controller is None or browser is None:
        raise RuntimeError(f"could not identify the Playwright controller and Chromium browser; descendants={children!r}")
    return ((controller[0], "playwright-controller"), (browser[0], "chromium-browser"))


def anonymous_rw_maps(pid: int):
    result = []
    for line in Path(f"/proc/{pid}/maps").read_text().splitlines():
        fields = line.split(maxsplit=5)
        if len(fields) < 2 or len(fields[1]) != 4 or fields[1][0] != "r" or fields[1][1] != "w" or fields[1][3] != "p":
            continue
        label = fields[5] if len(fields) == 6 else ""
        if label and not label.startswith("["):
            continue
        lo, hi = (int(part, 16) for part in fields[0].split("-", 1))
        if hi > lo:
            result.append((lo, hi, label))
    return result


def capture_heap(pid: int, name: str, output: Path):
    maps = anonymous_rw_maps(pid)
    mem_fd = os.open(f"/proc/{pid}/mem", os.O_RDONLY)
    manifest, buffers = [], []
    offset = 0
    try:
        with gzip.open(output, "wb", compresslevel=9) as dump:
            for lo, hi, label in maps:
                try:
                    data = os.pread(mem_fd, hi - lo, lo)
                except OSError:
                    continue
                if not data:
                    continue
                dump.write(data)
                buffers.append((lo, data))
                manifest.append({"virtual_start": lo, "virtual_end": lo + len(data),
                                 "raw_offset": offset, "size": len(data), "map_label": label})
                offset += len(data)
    finally:
        os.close(mem_fd)
    regions = [Region(start, len(data), True, "", "PAGE_READWRITE") for start, data in buffers]

    def read(address, length):
        for start, data in buffers:
            relative = address - start
            if 0 <= relative and relative + length <= len(data):
                return data[relative:relative + length]
        raise OSError("read crosses an uncaptured anonymous mapping")

    scanner = MemoryScanner(read, regions, redact=True)
    hits = list(scanner.scan())
    (output.with_suffix(output.suffix + ".regions.json")).write_text(
        json.dumps({"pid": pid, "process": name, "raw_bytes": offset, "regions": manifest}, indent=2) + "\n")
    return offset, hits, scanner.stats


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("results/linux-raw-demo"))
    parser.add_argument("--hold-seconds", type=float, default=2.0)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    server = LocalServer(("127.0.0.1", 0), CanaryHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}/"
    marker = "glasshouse-raw-" + uuid.uuid4().hex
    expected_cookie = "raw-demo-only-" + uuid.uuid4().hex
    session = None
    try:
        session_script = Path(__file__).with_name("linux_raw_session.cjs")
        session = subprocess.Popen(["node", str(session_script)],
                                   cwd=str(ROOT), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True)
        session.stdin.write(json.dumps({"url": url, "marker": marker, "cookieValue": expected_cookie}) + "\n")
        session.stdin.flush()
        ready = session.stdout.readline().strip()
        if ready != "READY":
            raise RuntimeError("Playwright session did not become ready: " + session.stderr.read())
        time.sleep(max(0.0, args.hold_seconds))
        targets = target_processes(os.getpid())
        hits_all = []
        dump_summary = []
        for pid, name in targets:
            dump_path = args.output / f"{name}.raw.gz"
            byte_count, hits, stats = capture_heap(pid, name, dump_path)
            dump_summary.append({"pid": pid, "process": name, "dump": dump_path.name,
                                 "raw_bytes": byte_count, "hits": len(hits),
                                 "stats": {"bytes_scanned": stats["bytes_scanned"],
                                           "bytes_read_errors": stats["bytes_read_errors"],
                                           "hits_by_parser": stats["hits_by_parser"],
                                           "candidate_anchors": stats["candidate_anchors"],
                                           "rejected_candidates": stats["rejected_candidates"]}})
            for hit in hits:
                hits_all.append({"pid": pid, "process": name, "framework": hit.action.framework,
                                 "method": hit.action.method, "kind": hit.action.kind.value,
                                 "risk": hit.action.risk.value, "flags": list(hit.action.flags),
                                 "target": hit.action.target, "detail": hit.action.detail,
                                 "offset": hit.offset})
        expected_cdp = set(CDP_COMMANDS)
        recovered_cdp = {hit["method"] for hit in hits_all
                         if hit["framework"] == "cdp" and hit["method"] in expected_cdp}
        recovered_pw = {hit["method"] for hit in hits_all
                        if hit["framework"] == "playwright" and hit["method"] in PLAYWRIGHT_CALLS}
        result = {"url": url, "browser": "Playwright Chromium", "pids": dump_summary,
                  "expected_cdp_commands": list(CDP_COMMANDS),
                  "recovered_cdp_commands": sorted(recovered_cdp),
                  "cdp_recovered": f"{len(recovered_cdp)}/{len(expected_cdp)}",
                  "expected_playwright_calls": list(PLAYWRIGHT_CALLS),
                  "recovered_playwright_calls": sorted(recovered_pw),
                  "playwright_recovered": f"{len(recovered_pw)}/{len(PLAYWRIGHT_CALLS)}",
                  "rows": hits_all}
        (args.output / "results.json").write_text(json.dumps(result, indent=2) + "\n")
        with (args.output / "results.jsonl").open("w", encoding="utf-8") as stream:
            for hit in hits_all:
                stream.write(json.dumps(hit, ensure_ascii=False) + "\n")
        session.stdin.write("capture\n")
        session.stdin.flush()
        session.wait(timeout=30)
        if session.returncode != 0:
            raise RuntimeError("Playwright session exited nonzero: " + session.stderr.read())
        print(f"CDP recovered: {result['cdp_recovered']}")
        print(f"Playwright calls recovered: {result['playwright_recovered']}")
        for summary in dump_summary:
            print(f"{summary['process']} PID {summary['pid']}: {summary['raw_bytes']} bytes -> {summary['dump']}")
        print(f"Results: {args.output / 'results.json'}")
    finally:
        if session is not None and session.poll() is None:
            try:
                session.stdin.write("abort\n")
                session.stdin.flush()
                session.wait(timeout=10)
            except Exception:
                session.kill()
        server.shutdown()


if __name__ == "__main__":
    main()
