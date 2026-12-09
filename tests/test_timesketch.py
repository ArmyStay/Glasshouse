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
