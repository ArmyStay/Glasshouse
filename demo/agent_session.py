"""Run a harmless Playwright session against the local Glasshouse canary."""
from __future__ import annotations
import argparse
import tempfile
from pathlib import Path
from playwright.sync_api import sync_playwright


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", default="http://127.0.0.1:8765/")
    args = parser.parse_args()
    screenshot = Path(tempfile.gettempdir()) / "glasshouse-canary.png"
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        context = browser.new_context()
        page = context.new_page()
        page.goto(args.url, wait_until="domcontentloaded")
        page.locator("#note").fill("glasshouse-demo-42")
        page.locator("#update").click()
        observed = page.locator("#result").inner_text()
        # Deliberately use a dummy cookie, never a real login/session value.
        context.add_cookies([{
            "name": "glasshouse_canary",
            "value": "demo-only-cookie-value",
            "url": args.url,
            "httpOnly": True,
            "sameSite": "Lax",
        }])
        cookie_names = [cookie["name"] for cookie in context.cookies()]
        page.screenshot(path=str(screenshot))
        print(f"Page title: {page.title()}")
        print(f"Observed result: {observed}")
        print(f"Cookie names: {', '.join(cookie_names)}")
        print(f"Screenshot saved outside the repository: {screenshot}")
        browser.close()

if __name__ == "__main__":
    main()
