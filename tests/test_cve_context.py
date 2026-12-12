from datetime import datetime, timezone
from glasshouse.parsers.cve_context import context_for_inventory, load_snapshot


def ms(date):
    return datetime.fromisoformat(date).replace(tzinfo=timezone.utc).timestamp() * 1000


def test_snapshot_pe_release_comparison_and_dates_are_not_exploit_claims():
    inventory = [{'component':'chrome', 'pid':42, 'version':(157, 0, 8103, 49), 'basis':'process_image_pe_version'}]
    report = context_for_inventory(inventory, ms('2026-11-10'))
    assert len(report['snapshot_sha256']) == 64 and report['snapshot_date'] == '2026-12-11'
    c = report['comparisons'][0]
    assert c['version_predates_release_with_fix'] and c['published_at_capture'] is True
    assert 'not established' in c['note']
    assert context_for_inventory(inventory, ms('2026-11-09'))['comparisons'][0]['published_at_capture'] is None
    assert context_for_inventory(inventory, ms('2026-11-01'))['comparisons'][0]['published_at_capture'] is False
    assert len(report['unknown_components']) == 3


def test_untrusted_heap_version_and_unknown_versions_never_match():
    report = context_for_inventory([{'component':'chrome', 'pid':4, 'version':(1,2,3,4), 'basis':'heap'},
                                    {'component':'chrome', 'pid':5, 'version':None, 'basis':'process_image_pe_version'}])
    assert not report['comparisons'] and len(report['unknown_components']) == 5
    assert 'not a clean verdict' in report['note']


def test_snapshot_generator_is_reproducible():
    import subprocess, sys
    snapshot, digest = load_snapshot()
    subprocess.run([sys.executable, 'tools/gen_cve_snapshot.py'], check=True)
    assert load_snapshot() == (snapshot, digest)
