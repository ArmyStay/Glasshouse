"""Regenerate the small, curated, offline CVE context snapshot.

Entries are intentionally restricted to the researched advisories and one
Chrome release. Update sources and date after review; this does not fetch data.
"""
import json
from pathlib import Path

snapshot = {
    'snapshot_date': '2026-12-11',
    'coverage': 'Curated examples only; not a comprehensive vulnerability database.',
    'advisories': [
        {'id': 'CVE-2025-9611', 'component': '@playwright/mcp', 'published': '2026-01-07', 'fixed': '0.0.40', 'source': 'https://github.com/advisories/GHSA-6fg3-hvw7-2fwq'},
        {'id': 'CVE-2025-49596', 'component': '@modelcontextprotocol/inspector', 'published': '2025-06-13', 'fixed': '0.14.1', 'source': 'https://github.com/advisories/GHSA-7f8r-222p-6f5g'},
        {'id': 'CVE-2026-53765', 'component': 'chrome-devtools-mcp', 'published': '2026-06-24', 'fixed': '1.1.0', 'platform': 'posix', 'source': 'https://github.com/ChromeDevTools/chrome-devtools-mcp/security/advisories/GHSA-3pvj-jv98-qhjq'},
        {'id': 'CVE-2026-125350', 'component': 'chrome', 'published': '2026-11-09', 'fixed': '157.0.8103.50', 'comparison': 'release_with_fix', 'source': 'https://chromereleases.googleblog.com/2026/11/stable-channel-update-for-desktop_018223192.html'},
    ],
}
path = Path(__file__).resolve().parents[1] / 'plugins/glasshouse/parsers/cve_snapshot.json'
try:
    previous = path.read_bytes()
except FileNotFoundError:
    previous = b''
newline = '\r\n' if b'\r\n' in previous else '\n'
rendered = json.dumps(snapshot, indent=2, sort_keys=True) + '\n'
with path.open('w', encoding='utf-8', newline='') as output:
    output.write(rendered.replace('\n', newline))
