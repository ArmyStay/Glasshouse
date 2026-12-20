"""Regression from the checked-in Windows pslist capture (not Cridex)."""
from pathlib import Path
from glasshouse.parsers.attribution import classify_process, derive_child_signals


def test_captured_browser_and_parent_selected_without_command_lines():
    capture = Path(__file__).resolve().parents[1] / 'reports' / 'exp 1' / 'pslist.txt'
    records = {}
    for line in capture.read_text(encoding='utf-16').splitlines():
        parts = line.split('\t')
        if len(parts) >= 3 and parts[0].isdigit() and parts[1].isdigit():
            records[int(parts[0])] = (int(parts[1]), parts[2])
    browsers = [(pid, ppid, name) for pid, (ppid, name) in records.items()
                if name.lower() in {'chrome.exe', 'msedge.exe'} and ppid in records]
    assert browsers, 'capture has no browser with a recorded parent'
    pid, parent, name = next((row for row in browsers if records[row[1]][1].lower() not in {'chrome.exe', 'msedge.exe'}))
    assert classify_process(name, '').selected
    children = [(child_name, '') for child_parent, child_name in records.values() if child_parent == parent]
    parent_result = classify_process(records[parent][1], '', child_signals=derive_child_signals(children))
    assert parent_result.selected, f'PID {parent} rejected: {parent_result.evidence}'
