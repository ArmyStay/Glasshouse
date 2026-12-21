from pathlib import Path


def test_linux_demo_holds_context_until_capture():
    script = (Path(__file__).resolve().parents[1] / "demo" / "linux_raw_session.cjs").read_text(encoding="utf-8")
    ready = script.index('process.stdout.write("READY\\n")')
    capture_wait = script.index("await lines.next()", ready)
    context_close = script.index("await context.close()", capture_wait)
    browser_close = script.index("await browser.close()", context_close)
    assert ready < capture_wait < context_close < browser_close
