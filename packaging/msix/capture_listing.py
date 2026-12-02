"""Capture a Store screenshot using the dashboard's fictional browser fixture."""

import runpy
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

ROOT = Path(__file__).resolve().parents[2]
FIXTURE = runpy.run_path(str(ROOT / "tests/e2e_dashboard.py"))


def main():
    server, thread = FIXTURE["_start_server"](locked=True)
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            page = browser.new_page(viewport={"width": 1440, "height": 900}, device_scale_factor=1)
            page.goto(server.dashboard_url)
            expect(page.locator("#findingCount")).to_have_text("(6)")
            target = ROOT / "docs/store/dashboard.png"
            page.screenshot(path=str(target))
            browser.close()
    finally:
        FIXTURE["_stop_server"](server, thread)


if __name__ == "__main__":
    main()
