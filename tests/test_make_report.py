import json
import subprocess
import sys
from pathlib import Path

from tools.make_report import main, read_jsonl, render_report


ROOT = Path(__file__).resolve().parents[1]


def test_real_positive_jsonl_reports_findings_and_traceable_locations():
    rows = read_jsonl(ROOT / 'reports' / 'ex 002' / 'results.jsonl')
    report = render_report(rows)
    assert '**Input:** 136 JSONL records' in report
    assert 'Typed-input request (`Input.insertText`)' in report
    assert 'Cookie-read request (`Storage.getCookies`)' in report
    assert 'PID 4020, offset 0x313e6490e00' in report
    assert '**Handle evidence:** 4 record(s)' in report
    assert '113557504 bytes scanned' in report
    assert 'not proof that an action completed' in report
    assert 'not event order' in report
    assert 'http://10.0.2.2:8765/' not in report
    assert '0d14f1e9' not in report


def test_negative_and_unknown_do_not_claim_clean_or_completed():
    rows = [
        {'source': 'scan-coverage', 'coverage': {'scanned_bytes': 42, 'unreadable_bytes': 0}},
        {'source': '', 'framework': 'cdp', 'method': 'Page.loadEventFired', 'risk': 'info'},
        {'source': 'handles', 'risk': 'low'}, {'source': 'handles', 'risk': 'low'},
    ]
    report = render_report(rows)
    assert '**Risk labels:** 0 high and 0 critical records' in report
    assert '**Sequence findings:** 0 records' in report
    assert '**Handle evidence:** 2 record(s)' in report
    assert "No records matched the report's four highlighted CDP methods" in report
    assert 'not indicate whether netscan ran' in report
    assert 'clean' not in report.lower()
    assert 'does not establish that the scan ran' in render_report([])


def test_sensitive_and_injected_free_text_are_never_echoed():
    secret = 'SECRET_password<script>injected</script>'
    row = {'framework': 'cdp', 'method': 'Input.insertText', 'pid': secret,
           'offset': secret, 'process': secret, 'detail': secret,
           'target': secret, 'risk': secret, 'source': secret}
    report = render_report([row])
    assert secret not in report
    assert 'PID not recorded, offset not recorded' in report


def test_missing_and_incomplete_coverage_warnings():
    assert 'Coverage and scan completion cannot be determined' in render_report([{}])
    report = render_report([{'source': 'candidate-selection', 'action': 'no_candidates'},
                            {'source': 'scan-coverage', 'coverage': {
                                'truncated_regions': 2, 'anchor_budget_exhausted': True}}])
    assert 'empty-candidate diagnostic' in report
    assert 'scanned bytes not recorded' in report
    assert '2 region(s) reported as truncated' in report
    assert 'anchor budget was reported exhausted' in report


def test_corrupt_json_does_not_produce_report(tmp_path, capsys):
    input_path = tmp_path / 'bad.jsonl'
    output_path = tmp_path / 'report.md'
    input_path.write_text('{"pid": 1}\nnot json\n', encoding='utf-8')
    assert main([str(input_path), '--output', str(output_path)]) == 1
    assert not output_path.exists()
    assert 'Invalid JSON at line 2' in capsys.readouterr().err


def test_cli_no_overwrite_and_no_input_modification(tmp_path):
    source = tmp_path / 'source.jsonl'
    source.write_text(json.dumps({'framework': 'cdp', 'method': 'Storage.getCookies'}) + '\n')
    original = source.read_bytes()
    output = tmp_path / 'report.md'
    result = subprocess.run([sys.executable, str(ROOT / 'tools/make_report.py'), str(source), '-o', str(output)], capture_output=True, text=True)
    assert result.returncode == 0 and 'Cookie-read request' in output.read_text()
    assert source.read_bytes() == original
    assert main([str(source), '-o', str(output)]) == 1
    assert main([str(source), '-o', str(source)]) == 1
    assert source.read_bytes() == original


def test_malformed_fields_do_not_crash_and_display_is_bounded():
    report = render_report([{'framework': [], 'method': {}, 'risk': [], 'source': []}] + [
        {'framework': 'cdp', 'method': 'Page.navigate', 'pid': 3, 'offset': 15}
        for _ in range(25)
    ])
    assert '25 matching JSONL record(s)' in report
    assert report.count('PID 3, offset 0xf') == 20
    assert '5 additional record(s)' in report
