"""Real-browser smoke test of SCOPE's local-only GUI. Fake fixture data only.

Run in CI after `pip install playwright` and `python -m playwright install chromium`.
Captures desktop/mobile screenshots for human review.
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

from playwright.sync_api import expect, sync_playwright

from koaf.gui import DashboardServer
from koaf.models import CheckOutcome, ExecutionState, Finding, Severity

BROWSER = os.environ.get("SCOPE_TEST_BROWSER", "chromium")
SCREENSHOTS = Path("artifacts/dashboard")


def _demo_findings() -> list[Finding]:
    return [
        Finding(
            "Network", "Local VPN interface inside Kali", "Not detected inside Kali",
            Severity.MEDIUM, "Compare the host and guest routing models.",
            outcome=CheckOutcome.REVIEW, control_id="NET-001",
        ),
        Finding(
            "DNS", "Resolver configuration", "Needs review", Severity.HIGH,
            "No upstream resolver could be confirmed.",
            outcome=CheckOutcome.REVIEW, control_id="DNS-001",
        ),
        Finding(
            "Host", "Hostname entropy", "test-host.local", Severity.LOW,
            "Hostnames can be identifying.", sensitive=True,
        ),
        Finding(
            "External", "Public IPv4", "203.0.113.44", Severity.INFO,
            "Public IPv4 as seen by an external service.", sensitive=True,
        ),
        Finding(
            "Browser", "Firefox WebRTC exposure", "Configured as recommended",
            Severity.LOW, "Review WebRTC policy for your threat model.",
        ),
        Finding(
            "Endpoint", "Secure Boot", "Not applicable", Severity.INFO, "Fixture only.",
            control_id="WIN-006", outcome=CheckOutcome.UNKNOWN,
            execution=ExecutionState.NOT_APPLICABLE,
        ),
    ]


def _start_server(*, locked: bool = False) -> tuple[DashboardServer, threading.Thread]:
    def runner(progress):
        progress(0, 2)
        time.sleep(0.7)
        progress(1, 2)
        time.sleep(0.7)
        progress(2, 2)
        return [Finding("Network", "Network interface inventory", "Observed",
                        Severity.INFO, "Fixture", control_id="NET-001")], []

    server = DashboardServer(
        _demo_findings(), [
            Finding(
                "Correlation", "No guest-side VPN interface detected",
                "Review routing model", Severity.MEDIUM,
                "A host-level VPN may still be active.",
            )
        ], redaction_locked=locked, runner=runner,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def _stop_server(server: DashboardServer, thread: threading.Thread) -> None:
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


def _check_session_cleanup(browser, live_server: DashboardServer) -> None:
    expiry, expiry_thread = _start_server()
    shutdown, shutdown_thread = _start_server()
    stopped = False
    try:
        page = browser.new_page()
        errors: list[str] = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.goto(expiry.dashboard_url)
        expect(page.locator("#findingCount")).to_have_text("(6)")
        page.locator("#revealButton").click()
        expect(page.get_by_text("203.0.113.44", exact=True)).to_be_visible()
        page.reload()
        expect(page.locator("#findingCount")).to_have_text("(6)")
        expect(page.get_by_text("203.0.113.44", exact=True)).to_have_count(0)
        baseline = page.evaluate("JSON.stringify(state.report)")
        page.locator("#baselineInput").set_input_files({
            "name": "baseline.json", "mimeType": "application/json", "buffer": baseline.encode(),
        })
        expect(page.locator("#baselineStatus")).to_contain_text("0 control-state changes")
        expiry._expires_at = time.monotonic() + 1
        # Capture the still-valid reveal response, then delay processing until after expiry.
        page.evaluate("""() => {
            const original = window.fetch;
            window.fetch = async (...args) => {
                const response = await original(...args);
                if (String(args[0]).endsWith('api/report?redact=0')) {
                    await new Promise(resolve => setTimeout(resolve, 6000));
                }
                return response;
            };
        }""")
        page.locator("#revealButton").click()
        expect(page.locator("body")).to_contain_text("SCOPE session ended.", timeout=10000)
        page.wait_for_function("() => state.report === null && state.baseline === null")
        expect(page.get_by_text("203.0.113.44", exact=True)).to_have_count(0)
        assert page.reload().status == 403
        assert page.request.get(expiry.dashboard_url + "api/report").status == 403

        page.goto(shutdown.dashboard_url)
        expect(page.locator("#findingCount")).to_have_text("(6)")
        page.locator("#revealButton").click()
        expect(page.get_by_text("203.0.113.44", exact=True)).to_be_visible()
        _stop_server(shutdown, shutdown_thread)
        stopped = True
        expect(page.locator("body")).to_contain_text("SCOPE session ended.", timeout=11000)
        expect(page.get_by_text("203.0.113.44", exact=True)).to_have_count(0)

        page.goto(live_server.dashboard_url)
        expect(page.locator("#privacyState")).to_have_text("Sensitive values hidden")
        expect(page.locator("#baselineStatus")).to_have_text("No baseline selected.")
        assert page.request.get(
            live_server.dashboard_url + "../" + expiry.session_token + "/api/report"
        ).status == 404
        assert not errors, errors
        page.close()
    finally:
        _stop_server(expiry, expiry_thread)
        if not stopped:
            _stop_server(shutdown, shutdown_thread)


def main() -> None:
    SCREENSHOTS.mkdir(parents=True, exist_ok=True)
    server, thread = _start_server()
    locked_server, locked_thread = _start_server(locked=True)
    try:
        with sync_playwright() as playwright:
            browser = getattr(playwright, BROWSER).launch(headless=True)
            errors: list[str] = []
            outbound: list[str] = []
            desktop = browser.new_page(
                viewport={"width": 1440, "height": 1000},
                device_scale_factor=1,
                accept_downloads=True,
            )
            desktop.on("pageerror", lambda error: errors.append(str(error)))
            desktop.on(
                "request",
                lambda request: outbound.append(request.url)
                if not request.url.startswith(
                    f"http://127.0.0.1:{server.server_port}/"
                )
                else None,
            )
            desktop.goto(server.dashboard_url, wait_until="networkidle")
            expect(desktop.locator("#findingCount")).to_have_text("(6)")

            assert desktop.title() == "SCOPE / Privacy posture"
            assert desktop.locator("#highCount").inner_text() == "1"
            assert desktop.locator("#mediumCount").inner_text() == "1"
            assert desktop.locator("#lowCount").inner_text() == "2"
            assert desktop.locator("#infoCount").inner_text() == "1"
            expect(desktop.locator("#heroTitle")).to_have_text("High-priority signals need review")
            expect(desktop.locator("#coverageValue")).to_have_text("5 / 5")
            expect(desktop.locator(".outcome-tag")).to_have_count(6)
            desktop.locator("#outcomeFilter").select_option("UNKNOWN")
            expect(desktop.locator(".finding")).to_have_count(1)
            desktop.locator("#outcomeFilter").select_option("ALL")
            expect(desktop.locator(".finding")).to_have_count(6)
            desktop.locator("#executionFilter").select_option("NOT_APPLICABLE")
            expect(desktop.locator(".finding")).to_have_count(1)
            expect(desktop.locator(".finding-title")).to_have_text("Secure Boot")
            desktop.locator("#executionFilter").select_option("ALL")
            expect(desktop.locator(".finding")).to_have_count(6)
            expect(desktop.locator("#categoryCoverage")).to_contain_text("Network")
            assert desktop.locator("#findingCount").inner_text() == "(6)"
            expect(desktop.locator("#privacyState")).to_have_text("Sensitive values hidden")
            assert desktop.get_by_text("203.0.113.44").count() == 0
            desktop.screenshot(path=str(SCREENSHOTS / "scope-desktop-1440.png"), full_page=True)

            desktop.locator('[data-filter="HIGH"]').click()
            expect(desktop.locator(".finding")).to_have_count(1)
            assert desktop.locator(".finding-title").inner_text() == "Resolver configuration"
            desktop.locator('[data-filter="ALL"]').click()
            expect(desktop.locator(".finding")).to_have_count(6)

            desktop.locator("#searchInput").fill("Firefox")
            expect(desktop.locator(".finding")).to_have_count(1)
            desktop.locator("#searchInput").fill("")
            desktop.locator('[data-category="Browser"]').click()
            expect(desktop.locator(".finding")).to_have_count(1)
            desktop.locator('[data-category="All"]').click()

            with desktop.expect_download() as download_info:
                desktop.locator("#exportButton").click()
            download = download_info.value
            assert download.suggested_filename == "scope-report-redacted.json"
            exported = SCREENSHOTS / "scope-redacted-sample.json"
            download.save_as(str(exported))
            raw_report = exported.read_text()
            assert "203.0.113.44" not in raw_report
            assert "test-host.local" not in raw_report
            assert json.loads(raw_report)["redacted"] is True
            desktop.locator("#baselineInput").set_input_files(str(exported))
            expect(desktop.locator("#baselineStatus")).to_contain_text("0 control-state changes")
            mismatch = json.loads(raw_report)
            mismatch["scope"]["external_enabled"] = not mismatch["scope"]["external_enabled"]
            desktop.locator("#baselineInput").set_input_files({
                "name": "mismatch.json", "mimeType": "application/json",
                "buffer": json.dumps(mismatch).encode("utf-8"),
            })
            expect(desktop.locator("#baselineStatus")).to_have_text(
                "Report platform or audit scope differs."
            )
            invalid = json.loads(raw_report)
            invalid["findings"][0]["outcome"] = "INVALID"
            desktop.locator("#baselineInput").set_input_files({
                "name": "invalid.json", "mimeType": "application/json",
                "buffer": json.dumps(invalid).encode("utf-8"),
            })
            expect(desktop.locator("#baselineStatus")).to_have_text(
                "Could not import a valid redacted SCOPE report."
            )
            invalid["findings"][0].update(outcome="PASS", execution="SKIPPED")
            desktop.locator("#baselineInput").set_input_files({
                "name": "inconsistent.json", "mimeType": "application/json",
                "buffer": json.dumps(invalid).encode("utf-8"),
            })
            expect(desktop.locator("#baselineStatus")).to_have_text(
                "Could not import a valid redacted SCOPE report."
            )
            for replacement in (None, "NET-999"):
                catalog = json.loads(raw_report)
                if replacement is None:
                    catalog["findings"].pop(0)
                else:
                    catalog["findings"][0]["control_id"] = replacement
                desktop.locator("#baselineInput").set_input_files({
                    "name": "catalog.json", "mimeType": "application/json",
                    "buffer": json.dumps(catalog).encode("utf-8"),
                })
                expect(desktop.locator("#baselineStatus")).to_have_text(
                    "Could not import a valid redacted SCOPE report."
                )
            duplicate = json.loads(raw_report)
            duplicate["findings"].append(duplicate["findings"][0])
            desktop.locator("#baselineInput").set_input_files({
                "name": "duplicate.json", "mimeType": "application/json",
                "buffer": json.dumps(duplicate).encode("utf-8"),
            })
            expect(desktop.locator("#baselineStatus")).to_have_text(
                "Could not import a valid redacted SCOPE report."
            )
            desktop.locator("#baselineInput").set_input_files(str(exported))
            expect(desktop.locator("#baselineStatus")).to_contain_text("0 control-state changes")

            desktop.locator("#revealButton").click()
            desktop.get_by_text("203.0.113.44", exact=True).wait_for()
            expect(desktop.locator("#privacyState")).to_have_text("Sensitive values revealed")
            desktop.locator("#revealButton").click()
            expect(desktop.locator("#privacyState")).to_have_text("Sensitive values hidden")

            mobile = browser.new_page(
                viewport={"width": 390, "height": 844}, device_scale_factor=1,
                is_mobile=BROWSER == "chromium", has_touch=True,
            )
            mobile.on("pageerror", lambda error: errors.append(str(error)))
            mobile.goto(server.dashboard_url, wait_until="networkidle")
            expect(mobile.locator("#findingCount")).to_have_text("(6)")
            expect(mobile.locator(".finding")).to_have_count(6)
            dimensions = mobile.evaluate("""() => ({
                viewport: window.innerWidth,
                pageWidth: document.documentElement.scrollWidth
            })""")
            assert dimensions["pageWidth"] <= dimensions["viewport"] + 1, dimensions
            mobile.screenshot(path=str(SCREENSHOTS / "scope-mobile-390.png"), full_page=True)

            locked = browser.new_page(viewport={"width": 1280, "height": 800})
            locked.goto(locked_server.dashboard_url, wait_until="networkidle")
            expect(locked.locator("#findingCount")).to_have_text("(6)")
            assert locked.locator("#revealButton").is_disabled()
            assert locked.locator("#revealLabel").inner_text() == "Redaction locked"
            assert "203.0.113.44" not in locked.locator("body").inner_text()

            desktop.locator("#auditButton").click()
            expect(desktop.locator("#auditProgress")).to_be_visible()
            expect(desktop.locator("#auditButton")).to_be_disabled()
            expect(desktop.locator("#auditStatus")).to_have_text(
                "Completed audit #2", timeout=10000,
            )
            expect(desktop.locator("#findingCount")).to_have_text("(1)")
            expect(desktop.locator("#heroTitle")).to_have_text("No controls evaluated")
            expect(desktop.locator("#changeList")).to_contain_text("NET-001")
            expect(desktop.locator("#historyList")).to_contain_text("Audit #1")
            expect(desktop.locator("#historyList")).to_contain_text("Audit #2")
            expect(desktop.locator("#baselineChanges")).to_contain_text("NET-001")
            desktop.locator("#clearBaseline").click()
            expect(desktop.locator("#baselineStatus")).to_have_text("No baseline selected.")
            expect(desktop.locator("#privacyState")).to_have_text("Sensitive values hidden")

            assert not errors, f"JavaScript exceptions: {errors}"
            assert not outbound, f"Outbound browser requests: {outbound}"
            _check_session_cleanup(browser, server)
            browser.close()
            print("BROWSER E2E PASSED: desktop, mobile, filtering, search, redaction,")
            print("JSON export, strict redaction lock, zero JS exceptions/outbound requests.")
            print("Screenshots saved under artifacts/dashboard/")
    finally:
        _stop_server(server, thread)
        _stop_server(locked_server, locked_thread)


if __name__ == "__main__":
    main()
