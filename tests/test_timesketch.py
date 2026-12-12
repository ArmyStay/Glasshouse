import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "plugins"))
import volatility3.plugins
volatility3.plugins.__path__.append(str(ROOT / "plugins"))
from volatility3.plugins.glasshouse import controlplane


def test_timesketch_fields_for_a_timestamped_record():
    record = {"pid": 4242, "process": "python.exe", "action": "read_cookies",
              "method": "Storage.getCookies", "target": "", "risk": "high",
              "time": 1765200000123}
    fields = controlplane.timesketch_fields(record)
    assert fields["message"].startswith("python.exe [4242] read_cookies: Storage.getCookies")
    assert fields["datetime"] == "2025-12-08T13:20:00.123000+00:00"  # ISO-8601, UTC
    assert "wall-clock" in fields["timestamp_desc"]


def test_timesketch_fields_for_an_untimed_record_stay_honest():
    record = {"pid": 7, "process": "chrome.exe", "action": "navigate",
              "method": "Page.navigate", "target": "https://x.test", "risk": "low",
              "time": None}
    fields = controlplane.timesketch_fields(record)
    assert "datetime" not in fields
    assert "memory-offset only" in fields["timestamp_desc"]
    assert "Page.navigate" in fields["message"]


def test_timesketch_message_is_sanitised():
    record = {"pid": 1, "process": "a.exe", "action": "type", "method": "Input.insertText",
              "target": "", "risk": "medium", "time": 0, "detail": ""}
    fields = controlplane.timesketch_fields(record)
    assert "\x1b" not in fields["message"]


def test_timesketch_time_field_never_raises():
    for weird in ("1765200000123", 1e308, float("nan"), object(), True, [1], {"t": 1}):
        record = {"pid": 1, "process": "a.exe", "action": "type", "method": "Input.insertText",
                  "target": "", "risk": "low", "time": weird}
        fields = controlplane.timesketch_fields(record)  # must not raise
        assert "message" in fields and "timestamp_desc" in fields


def test_timesketch_accepts_string_epoch():
    fields = controlplane.timesketch_fields({"pid": 1, "process": "a.exe", "action": "x",
                                            "method": "y", "target": "", "risk": "low",
                                            "time": "1765200000123"})
    assert fields.get("datetime") == "2025-12-08T13:20:00.123000+00:00"


def test_timesketch_rejects_out_of_range_epoch_without_datetime():
    fields = controlplane.timesketch_fields({"pid": 1, "process": "a.exe", "action": "x",
                                            "method": "y", "target": "", "risk": "low",
                                            "time": 1e308})
    assert "datetime" not in fields


def test_timesketch_falls_back_to_process_create_time():
    # Timesketch rows require datetime; rows without wall-clock times fall
    # back to the process create time and say so in timestamp_desc.
    record = {"pid": 7, "process": "chrome.exe", "action": "transport",
              "method": "shared_pipe_handle", "target": "", "risk": "low", "time": None}
    fields = controlplane.timesketch_fields(record, fallback_when=1765200000123)
    assert fields["datetime"] == "2025-12-08T13:20:00.123000+00:00"
    assert "fallback" in fields["timestamp_desc"] and "create time" in fields["timestamp_desc"]


def test_timesketch_fallback_desc_is_preserved_verbatim():
    record = {"pid": 7, "process": "chrome.exe", "action": "network",
              "method": "TCP.debug_listener", "target": "", "risk": "low", "time": None}
    fields = controlplane.timesketch_fields(
        record, fallback_when=1765200000123,
        fallback_desc="image capture time used as fallback; no wall-clock time recovered from the record")
    assert fields["datetime"] == "2025-12-08T13:20:00.123000+00:00"
    assert fields["timestamp_desc"] == "image capture time used as fallback; no wall-clock time recovered from the record"


def test_timesketch_prefers_wall_clock_over_fallback():
    record = {"pid": 7, "process": "chrome.exe", "action": "x", "method": "y",
              "target": "", "risk": "low", "time": 1765200000123}
    fields = controlplane.timesketch_fields(record, fallback_when=1)
    assert fields["datetime"] == "2025-12-08T13:20:00.123000+00:00"
    assert "wall-clock" in fields["timestamp_desc"] and "fallback" not in fields["timestamp_desc"]


def test_timesketch_fallback_is_also_defensive():
    # Bad fallback values must not raise and must not invent a datetime.
    record = {"pid": 7, "process": "chrome.exe", "action": "x", "method": "y",
              "target": "", "risk": "low", "time": None}
    for weird in (1e308, float("nan"), object(), "not-a-time", True):
        fields = controlplane.timesketch_fields(record, fallback_when=weird)
        assert "datetime" not in fields
        assert "memory-offset only" in fields["timestamp_desc"]


def test_time_source_is_explicit_and_unknown_is_null():
    assert controlplane.timesketch_fields({'time': 1000})['time_source'] == 'record'
    assert controlplane.timesketch_fields({'time': None}, fallback_when=1000)['time_source'] == 'process_create'
    assert controlplane.timesketch_fields({'time': None}, fallback_when=1000, fallback_desc='image capture time used as fallback')['time_source'] == 'image_capture'
    assert controlplane.timesketch_fields({'time': None})['time_source'] is None
