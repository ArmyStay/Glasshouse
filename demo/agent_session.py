"""Run a harmless, repeatable Playwright/CDP session against the local canary."""
from __future__ import annotations
import argparse
import os
import tempfile
import time
import uuid
from pathlib import Path
from playwright.sync_api import sync_playwright


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:8765/")
    parser.add_argument("--marker", help="Unique dummy marker; generated as a GUID if omitted (printed, not used as a process label)")
    parser.add_argument("--browser-debug-port", default=None, metavar="PORT",
                        help="Opt-in: pass a Chromium --remote-debugging-port argument to the launched browser. "
                             "Omit for an honest unlabelled run (Playwright's own pipe transport only).")
    parser.add_argument("--hold-seconds", type=int, default=180,
                        help="Keep controller/browser alive this long after the actions (default: 180; 0 disables the timed hold)")
    parser.add_argument("--wait-for-enter", action="store_true",
                        help="Hold until Enter is pressed, for manual memory capture")
    args = parser.parse_args()
    if args.hold_seconds < 0:
        parser.error("--hold-seconds must be zero or greater")
    marker = args.marker or "glasshouse-" + str(uuid.uuid4())
    screenshot = Path(tempfile.gettempdir()) / "glasshouse-canary.png"

    with sync_playwright() as playwright:
        launch_args = []
        if args.browser_debug_port is not None:
            launch_args.append(f"--remote-debugging-port={args.browser_debug_port}")
        browser = playwright.chromium.launch(headless=True, args=launch_args)
        try:
            context = browser.new_context()
            page = context.new_page()
            page.goto(args.url, wait_until="domcontentloaded")
            page.locator("#note").fill(marker)
            page.locator("#update").click()
            observed = page.locator("#result").inner_text()

            # Deliberately use only an invented cookie, never an account/session value.
            context.add_cookies([{
                "name": "glasshouse_canary",
                "value": "demo-only-cookie-value",
                "url": args.url,
                "httpOnly": True,
                "sameSite": "Lax",
            }])
            cdp_session = context.new_cdp_session(page)
            cdp_session.send("Runtime.evaluate", {"expression": "document.title"})
            cdp_session.send("Storage.getCookies")
            cdp_session.send("Page.captureScreenshot", {"format": "png"})
            cookie_names = [cookie["name"] for cookie in context.cookies()]
            page.screenshot(path=str(screenshot))

            print(f"Canary marker: {marker}")
            print(f"Page title: {page.title()}")
            print(f"Observed result: {observed}")
            print(f"Cookie names: {', '.join(cookie_names)}")
            print(f"Controller PID: {os.getpid()}")
            print(f"Screenshot saved outside the repository: {screenshot}")
            if args.wait_for_enter:
                input("Capture now, then press Enter to close the browser: ")
            elif args.hold_seconds:
                print(f"Keeping controller/browser alive for {args.hold_seconds} seconds for capture...")
                time.sleep(args.hold_seconds)
        finally:
            browser.close()

if __name__ == "__main__":
    main()
