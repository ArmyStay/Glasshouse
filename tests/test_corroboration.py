from glasshouse.parsers.corroboration import attach_corroboration, layer_of


def _row(pid=4412, framework="cdp", **kwargs):
    row = {"pid": pid, "process": "chrome.exe", "role": "command", "time": None,
           "framework": framework, "action": "read_cookies", "method": "Storage.getCookies",
           "target": "", "detail": "", "risk": "high", "flags": [], "count": 1,
           "offset": 0x1000, "source": "", "confidence": 0.8, "corroboration": []}
    row.update(kwargs)
    return row


def test_protocol_row_is_corroborated_by_kernel_transport():
    protocol = _row()
    transport = _row(framework="kernel", role="transport", action="debug_transport",
                     method="HANDLE.shared_file_object", confidence=0.8,
                     source="", flags=["shared_debug_transport_handle"])
    updated = attach_corroboration([protocol, transport])
    assert updated == 2
    assert protocol["corroboration"] == [{"layer": "kernel_handle", "records": 1}]
    assert transport["corroboration"] == [{"layer": "protocol_record", "records": 1}]
    assert "corroborated" in protocol["flags"] and "corroborated_by_1_layers" in protocol["flags"]
    assert protocol["confidence"] > 0.8 and protocol["confidence"] <= 1.0


def test_corroboration_never_uses_triage_coverage_or_another_process():
    triage = _row(framework="yara", role="triage", flags=["yara_triage", "triage_only_not_evidence"])
    coverage = _row(pid=0, framework="glasshouse", role="coverage", source="scan-coverage")
    other_process = _row(pid=9001, framework="network", role="network", source="netscan")
    protocol = _row()
    attach_corroboration([triage, coverage, other_process, protocol])
    assert layer_of(triage) is None and layer_of(coverage) is None
    assert protocol["corroboration"] == [] and "corroborated" not in protocol["flags"]
    assert protocol["confidence"] == 0.8
    assert triage["corroboration"] == [] and coverage["corroboration"] == []


def test_same_layer_records_do_not_corroborate_each_other():
    first = _row(offset=0x1000)
    second = _row(offset=0x2000, framework="playwright", method="page.click")
    attach_corroboration([first, second])
    assert first["corroboration"] == [] and second["corroboration"] == []
    assert first["confidence"] == second["confidence"] == 0.8


def test_many_layers_do_not_turn_a_weak_row_into_certainty():
    rows = [_row()] + [
        _row(framework="kernel", role="transport", flags=["shared_debug_transport_handle"]),
        _row(framework="network", role="network", source="netscan"),
        _row(framework="glasshouse", role="observation", source="vad-control-area"),
        _row(framework="canary", role="canary", flags=["canary_match"]),
    ]
    rows[0]["confidence"] = 0.5
    attach_corroboration(rows)
    assert len(rows[0]["corroboration"]) == 4
    assert rows[0]["confidence"] == 0.8   # capped at +0.3, not +0.6
