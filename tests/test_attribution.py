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
    assert result.selected is False
    matched = classify_process("customhost.exe", "customhost.exe C:\\app\\ms-playwright\\host.exe", "auto")
    assert matched.selected and matched.role == "uncertain"
    assert "commandline_marker:ms-playwright" in matched.evidence


def test_scope_all_keeps_unclassified_process_explicitly_uncertain():
    result = classify_process("other.exe", "other.exe", "all")
    assert result.selected and result.role == "uncertain"
    assert result.evidence == ["no_role_evidence"]


def test_parent_relationships_strengthen_but_do_not_hide_attribution():
    runtime_child = classify_process("node.exe", "node.exe worker.js", parent_name="chrome.exe")
    assert runtime_child.selected and runtime_child.role == "controller"
    assert "parent_is_browser" in runtime_child.evidence

    browser_child = classify_process("chrome.exe", "chrome.exe --type=renderer", "controllers",
                                     parent_name="node.exe", parent_command="node ms-playwright runner.js")
    assert browser_child.selected and browser_child.role == "browser"
    assert "parent_is_runtime" in browser_child.evidence
    assert "parent_marker:ms-playwright" in browser_child.evidence


def test_debug_pipe_is_explicit_transport_and_firefox_is_unparsed():
    pipe = classify_process("chrome.exe", "chrome.exe --remote-debugging-pipe")
    assert "debug_pipe_transport" in pipe.evidence
    assert "debug_port_transport" not in pipe.evidence
    firefox = classify_process("firefox.exe", "firefox.exe")
    assert firefox.selected and firefox.role == "browser"
    assert "browser_unparsed:firefox" in firefox.evidence


def test_temp_profile_and_requested_controller_markers_are_detected():
    temp = classify_process("chrome.exe", r"chrome.exe --user-data-dir=C:\\Users\\test\\AppData\\Local\\Temp\\profile")
    assert "commandline_marker:user_data_dir_temp" in temp.evidence
    for marker in ("browser-use", "stagehand"):
        result = classify_process("python.exe", f"python run {marker}")
        assert result.role == "controller" and result.selected
