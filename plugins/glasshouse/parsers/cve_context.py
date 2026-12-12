"""Offline, incomplete advisory context. Matches are never proof of exploitation."""
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


def load_snapshot():
    data = Path(__file__).with_name('cve_snapshot.json').read_bytes()
    return json.loads(data), hashlib.sha256(data).hexdigest()


def context_for_inventory(inventory, capture_ms=None):
    """Compare only verified image PE versions; never trust heap version text.

    Browser comparison is against the reported stable release containing a
    fix, not an affected-range claim. Package versions do not follow from the
    Node executable version, so npm advisories are deliberately unknown.
    """
    snapshot, digest = load_snapshot()
    observations, unknown, comparisons = [], [], []
    for item in inventory:
        component = item.get('component', '')
        version = item.get('version')
        if item.get('basis') != 'process_image_pe_version' or component != 'chrome' or not isinstance(version, (tuple, list)) or len(version) != 4 or not all(isinstance(n, int) and 0 <= n <= 65535 for n in version):
            unknown.append({'component': component or 'unknown', 'pid': item.get('pid'), 'reason': 'verified product PE version unavailable or component mapping unsupported'})
            continue
        observations.append({'component': component, 'pid': item.get('pid'), 'version': '.'.join(map(str, version)), 'match_basis': 'process_image_pe_version', 'component_identity_basis': 'process_and_module_name_unverified'})
        for advisory in snapshot['advisories']:
            if advisory['component'] != component or advisory.get('comparison') != 'release_with_fix':
                continue
            cutoff = tuple(map(int, advisory['fixed'].split('.')))
            published_before_capture = None
            if capture_ms is not None:
                try:
                    capture_day = datetime.fromtimestamp(capture_ms / 1000, timezone.utc).date()
                    published_day = datetime.fromisoformat(advisory['published']).date()
                    if capture_day != published_day:
                        published_before_capture = published_day < capture_day
                except (ValueError, TypeError, OverflowError, OSError):
                    pass
            comparisons.append({'advisory': advisory['id'], 'pid': item.get('pid'),
                                'published': advisory['published'], 'published_by_snapshot': advisory['published'] <= snapshot['snapshot_date'],
                                'published_at_capture': published_before_capture,
                                'release_with_fix': advisory['fixed'],
                                'version_predates_release_with_fix': tuple(version) < cutoff,
                                'source': advisory['source'],
                                'note': 'Name-based component identification is unverified. Release comparison only; affected range, exploitation and causation not established.'})
    for component in ('@playwright/mcp', '@modelcontextprotocol/inspector', 'chrome-devtools-mcp'):
        unknown.append({'component': component, 'pid': None, 'reason': 'npm package version not established by a process PE version'})
    return {'snapshot_date': snapshot['snapshot_date'], 'snapshot_sha256': digest,
            'coverage': snapshot['coverage'], 'observed_pe_versions': observations,
            'comparisons': comparisons, 'unknown_components': unknown,
            'note': 'Incomplete snapshot; no match is not a clean verdict. Publication dates do not establish exploitation.'}
