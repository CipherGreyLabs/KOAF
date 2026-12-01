"""Smoke and security tests for the private SCOPE browser dashboard."""

import http.client
import json
import socket
import threading

from koaf.gui import DashboardServer
from koaf.models import Finding, Severity


def _demo_findings():
    return [
        Finding(
            category="External",
            title="Public IPv4",
            status="203.0.113.17",
            severity=Severity.INFO,
            details="Public address observed by a third party.",
            sensitive=True,
        ),
        Finding(
            category="Browser",
            title="Firefox WebRTC exposure",
            status="Review needed",
            severity=Severity.MEDIUM,
            details="Review browser settings.",
        ),
    ]


def _request(server, path, *, host=None, origin=None, fetch_site=None,
             method="GET", action=None, body=None):
    connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
    headers = {"Host": host or f"127.0.0.1:{server.server_port}"}
    if origin is not None:
        headers["Origin"] = origin
    if fetch_site is not None:
        headers["Sec-Fetch-Site"] = fetch_site
    if action is not None:
        headers["X-SCOPE-Action"] = action
    connection.request(method, path, headers=headers, body=body)
    response = connection.getresponse()
    body = response.read()
    status, response_headers = response.status, dict(response.getheaders())
    connection.close()
    return status, body, response_headers


def test_dashboard_report_redacted_by_default():
    server = DashboardServer(_demo_findings(), [], external_enabled=False)
    try:
        report = server.report()
        assert report["redacted"] is True
        assert report["external_enabled"] is False
        assert report["findings"][0]["status"] == "REDACTED"
        assert server.report(redact=False)["findings"][0]["status"] == "203.0.113.17"
    finally:
        server.server_close()


def test_redaction_lock_never_returns_raw_values():
    server = DashboardServer(_demo_findings(), [], redaction_locked=True)
    try:
        report = server.report(redact=False)
        assert report["redacted"] is True
        assert report["findings"][0]["status"] == "REDACTED"
    finally:
        server.server_close()


def test_dashboard_http_is_private_and_assets_are_served():
    server = DashboardServer(_demo_findings(), [])
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        base = f"/{server.session_token}/"
        status, body, headers = _request(server, base)
        assert status == 200
        assert b"Privacy posture" in body
        assert headers["Cache-Control"] == "no-store"
        assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]

        status, body, _ = _request(server, base + "assets/app.css")
        assert status == 200
        assert b".sidebar" in body

        status, body, _ = _request(server, base + "assets/app.js")
        assert status == 200
        assert b"loadReport" in body

        status, body, _ = _request(server, base + "api/report")
        assert status == 200
        assert json.loads(body)["findings"][0]["status"] == "REDACTED"

        status, body, _ = _request(server, base + "api/report?redact=0")
        assert status == 200
        assert json.loads(body)["findings"][0]["status"] == "203.0.113.17"

        status, _, _ = _request(server, "/not-the-session/api/report")
        assert status == 404

        status, _, _ = _request(server, base, host="evil.example")
        assert status == 403

        status, _, _ = _request(server, base, origin="https://evil.example")
        assert status == 403

        status, _, _ = _request(server, base, fetch_site="cross-site")
        assert status == 403

        status, _, _ = _request(server, base + "api/report?" + "&".join("x=1" for _ in range(9)))
        assert status == 400
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=3)


def test_locked_http_report_ignores_reveal_query():
    server = DashboardServer(_demo_findings(), [], redaction_locked=True)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        status, body, _ = _request(
            server, f"/{server.session_token}/api/report?redact=0"
        )
        assert status == 200
        assert json.loads(body)["findings"][0]["status"] == "REDACTED"
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=3)


def test_gui_cli_uses_local_first_engine_and_no_file_logging(monkeypatch):
    import sys

    from koaf import cli, gui

    observed = {}

    class SilentLogger:
        def info(self, *_args, **_kwargs):
            return None

    class FakeEngine:
        def __init__(self, logger, external_enabled=False):
            observed["external_enabled"] = external_enabled

        def run(self):
            return _demo_findings(), []

    monkeypatch.setattr(sys, "argv", ["koaf", "--gui"])
    monkeypatch.setattr(
        cli, "setup_logger", lambda **kwargs: observed.setdefault("logging", kwargs)
        and SilentLogger()
    )
    monkeypatch.setattr(cli, "AuditEngine", FakeEngine)
    monkeypatch.setattr(
        gui, "launch_dashboard", lambda findings, alerts, **kwargs: observed.update(kwargs)
    )

    assert cli.main() == 0
    assert observed["external_enabled"] is False
    assert observed["redaction_locked"] is False
    assert observed["logging"]["enable_file"] is False
    assert observed["logging"]["enable_console"] is False


def test_audit_post_requires_origin_action_and_session():
    entered = threading.Event()
    release = threading.Event()

    def runner(progress):
        entered.set()
        progress(0, 1)
        release.wait(5)
        progress(1, 1)
        return _demo_findings(), []

    server = DashboardServer(_demo_findings(), [], runner=runner)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        path = f"/{server.session_token}/api/audit"
        origin = f"http://127.0.0.1:{server.server_port}"
        assert _request(server, path)[0] == 404
        assert _request(server, path, method="POST", action="audit", body="")[0] == 403
        assert _request(server, path, method="POST", origin=origin, body="")[0] == 403
        assert _request(server, path, method="POST", origin="https://example.test",
                        action="audit", body="")[0] == 403
        assert _request(server, "/wrong/api/audit", method="POST", origin=origin,
                        action="audit", body="")[0] == 404
        assert _request(server, path, method="POST", origin=origin,
                        action="audit", body="unexpected")[0] == 400
        assert not entered.is_set()
        assert _request(server, path, method="POST", origin=origin,
                        action="audit", body="")[0] == 202
        assert entered.wait(2)
        assert _request(server, path, method="POST", origin=origin,
                        action="audit", body="")[0] == 409
        assert server.report()["audit"]["state"] == "running"
    finally:
        release.set()
        server.shutdown()
        server.server_close()
        worker.join(timeout=3)


def test_dashboard_connection_deadline(monkeypatch):
    from koaf import gui

    monkeypatch.setattr(gui, "_REQUEST_DEADLINE", 0.2)
    server = DashboardServer(_demo_findings(), [])
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        with socket.create_connection(("127.0.0.1", server.server_port), timeout=3) as client:
            client.sendall(b"GET / HTTP/1.1\r\nHost: ")
            try:
                assert client.recv(1) == b""
            except ConnectionResetError:
                pass
        monkeypatch.setattr(gui, "_REQUEST_DEADLINE", 15.0)
        assert _request(server, f"/{server.session_token}/")[0] == 200
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=3)


def test_expired_session_denies_all_http_access(monkeypatch):
    server = DashboardServer(_demo_findings(), [])
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        base = f"/{server.session_token}/"
        assert _request(server, base)[0] == 200
        monkeypatch.setattr(server, "_expires_at", 0)
        assert _request(server, base)[0] == 403
        assert _request(server, base + "api/report?redact=0")[0] == 403
        origin = f"http://127.0.0.1:{server.server_port}"
        assert _request(server, base + "api/audit", method="POST",
                        origin=origin, action="audit", body="")[0] == 403
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=3)


def test_duplicate_fetch_site_headers_are_rejected():
    server = DashboardServer(_demo_findings(), [])
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
        try:
            connection.putrequest("GET", f"/{server.session_token}/")
            connection.putheader("Sec-Fetch-Site", "same-origin")
            connection.putheader("Sec-Fetch-Site", "cross-site")
            connection.endheaders()
            response = connection.getresponse()
            assert response.status == 403
            response.read()
        finally:
            connection.close()
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=3)


def test_idle_expiry_releases_report_without_http_request(monkeypatch):
    server = DashboardServer(_demo_findings(), [])
    try:
        monkeypatch.setattr(server, "_expires_at", 0)
        server.service_actions()
        report = server.session.report(False)
        assert report["redacted"]
        assert not report["findings"]
        assert not report["history"]
        assert not server.session.start()
        assert not server.session_valid()
    finally:
        server.server_close()


def test_server_close_releases_report():
    server = DashboardServer(_demo_findings(), [])
    server.server_close()
    assert not server.session.report(False)["findings"]
    assert not server.session.report(False)["history"]
