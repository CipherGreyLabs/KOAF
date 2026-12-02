"""Private, dependency-free web dashboard for SCOPE audit results.

The server binds only to 127.0.0.1 on an ephemeral port. Every resource is
protected by an unpredictable session path; no telemetry, CDN, or remote assets
are used. Closing the process discards the report held in memory.
"""

from __future__ import annotations

import json
import secrets
import socket
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from urllib.parse import parse_qs, urlsplit

from koaf.models import Finding
from koaf.session import AuditSession, Runner

_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; "
    "connect-src 'self'; img-src 'self' data:; base-uri 'none'; "
    "form-action 'none'; frame-ancestors 'none'"
)
_REQUEST_DEADLINE = 15.0
_SESSION_LIFETIME = 12 * 60 * 60
_ASSETS = {
    "": ("index.html", "text/html; charset=utf-8"),
    "assets/app.css": ("app.css", "text/css; charset=utf-8"),
    "assets/app.js": ("app.js", "text/javascript; charset=utf-8"),
}


class DashboardServer(ThreadingHTTPServer):
    """In-memory, loopback-only HTTP server for a single audit session."""

    daemon_threads = True
    request_queue_size = 16

    def __init__(
        self,
        findings: list[Finding],
        alerts: list[Finding],
        *,
        external_enabled: bool = False,
        redaction_locked: bool = False,
        port: int = 0,
        runner: Runner | None = None,
    ) -> None:
        self._slots = threading.BoundedSemaphore(16)
        self.session_token = secrets.token_urlsafe(24)
        self._expires_at = time.monotonic() + _SESSION_LIFETIME
        self.session = AuditSession(
            findings, alerts, runner=runner, redaction_locked=redaction_locked,
        )
        self.external_enabled = external_enabled
        self.redaction_locked = redaction_locked
        super().__init__(("127.0.0.1", port), DashboardHandler)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        # Socket timeouts alone reset whenever another byte arrives.
        def close_connection():
            try:
                request.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        timer = threading.Timer(_REQUEST_DEADLINE, close_connection)
        timer.daemon = True
        try:
            timer.start()
            super().process_request_thread(request, client_address)
        finally:
            timer.cancel()
            self._slots.release()

    def session_valid(self) -> bool:
        if time.monotonic() < self._expires_at:
            return True
        self.session.close()
        return False

    def session_remaining_ms(self) -> int:
        return max(0, int((self._expires_at - time.monotonic()) * 1000))

    def service_actions(self) -> None:
        # Called by serve_forever even without incoming requests.
        self.session_valid()

    def server_close(self) -> None:
        self.session.close()
        super().server_close()

    def handle_error(self, request, client_address):
        # Do not print request paths or exception data from a private session.
        pass

    @property
    def dashboard_url(self) -> str:
        return f"http://127.0.0.1:{self.server_port}/{self.session_token}/"

    def report(self, redact: bool = True) -> dict:
        self.session_valid()
        redact = redact or self.redaction_locked
        return {
            **self.session.report(redact),
            "redaction_locked": self.redaction_locked,
            "external_enabled": self.external_enabled,
        }


class DashboardHandler(BaseHTTPRequestHandler):
    server: DashboardServer
    timeout = 10

    def log_message(self, format: str, *args) -> None:
        # Requests, paths and session tokens must not be logged.
        return

    def _send(self, status: int, data: bytes, mime_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", mime_type)
        if status != 204:
            self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy", _CSP)
        if status in {200, 204, 202, 409}:
            self.send_header("X-SCOPE-Remaining-Ms", str(self.server.session_remaining_ms()))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _authorized(self) -> bool:
        expected_host = f"127.0.0.1:{self.server.server_port}"
        origin = self.headers.get("Origin")
        fetch_site = self.headers.get_all("Sec-Fetch-Site")
        return (
            self.server.session_valid()
            and self.client_address[0] == "127.0.0.1"
            and self.headers.get_all("Host") == [expected_host]
            and fetch_site in (None, ["none"], ["same-origin"])
            and (origin is None or self.headers.get_all("Origin") == [f"http://{expected_host}"])
        )

    def do_GET(self) -> None:
        if not self._authorized():
            self._send(403, b"Forbidden", "text/plain; charset=utf-8")
            return

        try:
            parsed = urlsplit(self.path)
        except ValueError:
            self._send(400, b"Invalid request", "text/plain; charset=utf-8")
            return
        prefix = f"/{self.server.session_token}/"
        if parsed.scheme or parsed.netloc or not parsed.path.startswith(prefix):
            self._send(404, b"Not found", "text/plain; charset=utf-8")
            return

        resource = parsed.path[len(prefix) :]
        if resource == "api/session":
            self._send(204, b"", "text/plain; charset=utf-8")
            return
        if resource == "api/report":
            try:
                query = parse_qs(parsed.query, keep_blank_values=True, max_num_fields=8)
            except ValueError:
                self._send(400, b"Invalid query", "text/plain; charset=utf-8")
                return
            requested_raw = query.get("redact", ["1"]) == ["0"]
            payload = self.server.report(redact=not requested_raw)
            data = json.dumps(payload, ensure_ascii=True).encode("utf-8")
            if not self.server.session_valid():
                self._send(403, b"Forbidden", "text/plain; charset=utf-8")
                return
            self._send(200, data, "application/json; charset=utf-8")
            return

        asset = _ASSETS.get(resource)
        if asset is None:
            self._send(404, b"Not found", "text/plain; charset=utf-8")
            return

        name, mime_type = asset
        data = files("koaf").joinpath("assets", name).read_bytes()
        self._send(200, data, mime_type)

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_POST(self) -> None:
        expected_origin = f"http://127.0.0.1:{self.server.server_port}"
        self.close_connection = True
        if (
            not self._authorized()
            or self.headers.get_all("Origin") != [expected_origin]
            or self.headers.get_all("X-SCOPE-Action") != ["audit"]
        ):
            self._send(403, b"Forbidden", "text/plain; charset=utf-8")
            return
        if self.path != f"/{self.server.session_token}/api/audit":
            self._send(404, b"Not found", "text/plain; charset=utf-8")
            return
        if (
            self.headers.get_all("Content-Length") != ["0"]
            or self.headers.get_all("Transfer-Encoding") is not None
        ):
            self._send(400, b"Expected an empty request", "text/plain; charset=utf-8")
            return
        started = self.server.session.start()
        self._send(
            202 if started else 409,
            b'{"started":true}' if started else b'{"started":false}',
            "application/json; charset=utf-8",
        )


def launch_dashboard(
    findings: list[Finding],
    alerts: list[Finding],
    *,
    external_enabled: bool = False,
    redaction_locked: bool = False,
    open_browser: bool = True,
    runner: Runner | None = None,
) -> None:
    """Consume the initial report lists and show a private UI until interrupted."""
    server = DashboardServer(
        findings,
        alerts,
        external_enabled=external_enabled,
        redaction_locked=redaction_locked,
        runner=runner,
    )
    # The CLI transfers ownership of these lists to this entry point.
    findings.clear()
    alerts.clear()
    print("SCOPE dashboard (local-only):", server.dashboard_url, flush=True)
    print("Session expires after 12 hours. Restart SCOPE to open a new dashboard.")
    print("Press Ctrl+C to close. No report is uploaded or saved automatically.")
    try:
        if open_browser:
            webbrowser.open(server.dashboard_url)
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        print("\nSCOPE dashboard closed.")
    finally:
        server.server_close()
