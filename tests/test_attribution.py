import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plugins"))
from glasshouse.parsers.attribution import classify_process


def test_only_evidence_based_processes_are_selected_automatically():
    unrelated_python = classify_process("python.exe", "python.exe C:\\scripts\\cleanup.py", "auto")
    assert not unrelated_python.selected
    assert unrelated_python.role == "runtime"
    playwright_driver = classify_process("node.exe", "node.exe C:\\app\\playwright\\run.js", "auto")
    assert playwright_driver.selected and playwright_driver.role == "controller"
    chromium = classify_process("chrome.exe", "chrome.exe --type=renderer", "auto")
    assert chromium.selected and chromium.role == "browser"


def test_unknown_keyword_match_is_labeled_uncertain():
    result = classify_process("customhost.exe", "customhost.exe --agent-mode", "auto")
    assert result.selected is False  # generic 'agent' is not enough evidence
    matched = classify_process("customhost.exe", "customhost.exe C:\\app\\playwright\\host.exe", "auto")
    assert matched.selected and matched.role == "uncertain"
    assert "commandline_marker:playwright" in matched.evidence


def test_scope_all_keeps_unclassified_process_explicitly_uncertain():
    result = classify_process("other.exe", "other.exe", "all")
    assert result.selected and result.role == "uncertain"
    assert result.evidence == ["no_role_evidence"]
