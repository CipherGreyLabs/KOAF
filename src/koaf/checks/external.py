"""Explicitly opt-in external visibility checks."""

from __future__ import annotations

import ipaddress
import json
import multiprocessing
import threading
import time
from http.client import HTTPResponse
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from koaf import __version__
from koaf.models import CheckOutcome, ExecutionState, Finding, Severity

_ALLOWED_EXTERNAL_HOSTS = frozenset({"api.ipify.org", "api6.ipify.org", "ipinfo.io"})
_MAX_RESPONSE_BYTES = 64 * 1024


def _classify_provider(org: str) -> str:
    """Classify provider text using intentionally cautious heuristics."""
    text = org.lower()
    vpn_terms = ["vpn", "nord", "mullvad", "proton", "surfshark", "expressvpn"]
    datacenter_terms = [
        "hosting",
        "cloud",
        "datacenter",
        "data center",
        "vps",
        "server",
        "digitalocean",
        "amazon",
        "aws",
        "google",
        "microsoft",
        "azure",
        "ovh",
        "hetzner",
        "leaseweb",
        "m247",
        "datacamp",
    ]
    isp_terms = [
        "telecom",
        "communications",
        "broadband",
        "cable",
        "fiber",
        "fibre",
        "proximus",
        "telenet",
        "orange",
        "vodafone",
        "ziggo",
        "kpn",
        "scarlet",
    ]

    if any(term in text for term in vpn_terms):
        return "VPN-like provider"
    if any(term in text for term in datacenter_terms):
        return "Datacenter or hosting-like provider"
    if any(term in text for term in isp_terms):
        return "Residential ISP-like provider"
    return "Unknown provider type"


def _validated_request(url: str) -> Request:
    parsed = urlsplit(url)
    if parsed.scheme != "https" or parsed.hostname not in _ALLOWED_EXTERNAL_HOSTS:
        raise ValueError("External lookup URL is not permitted")
    if (
        parsed.username is not None or parsed.password is not None
        or parsed.port not in {None, 443}
    ):
        raise ValueError("External lookup URL contains unsupported authority data")
    return Request(url, headers={"User-Agent": f"SCOPE/{__version__}"})


class _AllowlistedRedirectHandler(HTTPRedirectHandler):
    """Validate redirects before urllib makes another network request."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _validated_request(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open_allowed(url: str, timeout: float):
    request = _validated_request(url)
    return build_opener(_AllowlistedRedirectHandler()).open(request, timeout=timeout)


def _read_limited(response: HTTPResponse) -> bytes:
    # urllib may follow redirects, so validate the final destination as well.
    _validated_request(response.geturl())
    payload = response.read(_MAX_RESPONSE_BYTES + 1)
    if len(payload) > _MAX_RESPONSE_BYTES:
        raise ValueError("External lookup response exceeded the size limit")
    return payload


def _lookup_worker(sender, url: str, timeout: float, require_json: bool) -> None:
    """Perform network I/O in a disposable process, including DNS and TLS."""
    with sender:
        try:
            with _open_allowed(url, timeout=timeout) as response:
                if require_json and response.headers.get_content_type() != "application/json":
                    raise ValueError("Unexpected content type")
                payload = _read_limited(response)
            sender.send_bytes(b"\x00" + payload)
        except Exception:
            # Do not send exception strings containing URLs or local proxy data.
            sender.send_bytes(b"\x01")


def _bounded_lookup(
    url: str, timeout: float, require_json: bool, *, worker=_lookup_worker,
) -> bytes:
    _validated_request(url)
    if timeout <= 0:
        raise ValueError("External lookup deadline must be positive")
    deadline = time.monotonic() + timeout
    context = multiprocessing.get_context("spawn")
    receiver, sender = context.Pipe(duplex=False)
    process = context.Process(
        target=worker, args=(sender, url, timeout, require_json), daemon=True,
    )
    received = threading.Event()
    messages: list[bytes] = []

    def read_reply():
        # A readable pipe may contain only part of a frame. Keep the
        # potentially blocking receive off the deadline-enforcing thread.
        try:
            messages.append(receiver.recv_bytes(_MAX_RESPONSE_BYTES + 1))
        except (EOFError, OSError):
            pass
        finally:
            receiver.close()
            received.set()

    reader = threading.Thread(target=read_reply, daemon=True)
    reader_started = False
    try:
        process.start()
        sender.close()
        reader.start()
        reader_started = True
        if not received.wait(max(0, deadline - time.monotonic())):
            raise TimeoutError("External lookup deadline exceeded")
        if time.monotonic() >= deadline:
            raise TimeoutError("External lookup deadline exceeded")
        if not messages or not messages[0] or messages[0][0] != 0:
            raise ValueError("External lookup failed")
        return messages[0][1:]
    finally:
        sender.close()
        if process.pid is not None:
            process.join(timeout=0)
            if process.is_alive():
                process.kill()
                process.join(timeout=1)
            if not process.is_alive():
                process.close()
        else:
            process.close()
        if reader_started:
            reader.join(timeout=0.2)
        else:
            receiver.close()


def _http_json(url: str, timeout: int = 5) -> dict:
    data = json.loads(_bounded_lookup(url, timeout, True).decode())
    if not isinstance(data, dict):
        raise ValueError("External lookup returned an unexpected JSON structure")
    return data


def _http_text(url: str, timeout: int = 5) -> str:
    return _bounded_lookup(url, timeout, False).decode().strip()


def _public_ip(value: str, version: int) -> bool:
    address = ipaddress.ip_address(value)
    return (
        address.version == version and address.is_global
        and not address.is_multicast and not address.is_reserved
        and getattr(address, "scope_id", None) is None
    )


def check_external(enabled: bool = False) -> list[Finding]:
    """Inspect public visibility only when external checks are explicitly enabled."""
    if not enabled:
        return [
            Finding(
                category="External",
                title="Public IPv4",
                control_id="EXT-001",
                status="Skipped by user",
                execution=ExecutionState.SKIPPED,
                selected=False,
                severity=Severity.INFO,
                outcome=CheckOutcome.UNKNOWN,
                details=(
                    "External IP lookup is disabled by default. Use --external to explicitly "
                    "enable third-party visibility checks."
                ),
            )
        ]

    findings: list[Finding] = []

    try:
        ip = _http_text("https://api.ipify.org", timeout=5)
        if not _public_ip(ip, 4):
            raise ValueError("External IPv4 lookup returned an invalid IPv4 address")
        findings.append(
            Finding(
                category="External",
                title="Public IPv4",
                status=ip,
                severity=Severity.INFO,
                outcome=CheckOutcome.INFO,
                details=(
                    "Shows the IPv4 address observed by an external service. This helps compare "
                    "visible IP with expected VPN or ISP exit."
                ),
                sensitive=True,
            )
        )
    except Exception as exc:
        findings.append(
            Finding(
                category="External",
                title="Public IPv4",
                status="Unable to retrieve",
                execution=ExecutionState.ERROR,
                severity=Severity.INFO,
                outcome=CheckOutcome.UNKNOWN,
                details=(
                    "External IPv4 lookup failed. This may be due to no internet or "
                    "HTTPS blocking."
                ),
                evidence=str(exc),
                sensitive_evidence=True,
            )
        )
        ip = None

    try:
        if ip is None:
            raise ValueError("IPv4 observation unavailable")
        ipinfo = _http_json(f"https://ipinfo.io/{ip}/json", timeout=5)
        org = ipinfo.get("org", "Unknown")
        if not isinstance(org, str):
            raise ValueError("External provider metadata has an invalid type")
        provider_type = _classify_provider(org)
        findings.append(
            Finding(
                category="External",
                title="External provider classification",
                control_id="EXT-002",
                status=provider_type,
                severity=Severity.INFO,
                outcome=(
                    CheckOutcome.UNKNOWN if provider_type == "Unknown provider type"
                    else CheckOutcome.INFO
                ),
                details=(
                    "Classifies the visible external provider using public IP registration data. "
                    "This is a heuristic, not proof of VPN or ISP usage."
                ),
                evidence=org,
                sensitive_evidence=True,
            )
        )
    except Exception as exc:
        findings.append(
            Finding(
                category="External",
                title="External provider classification",
                status="Unable to classify",
                execution=ExecutionState.SKIPPED if ip is None else ExecutionState.ERROR,
                severity=Severity.INFO,
                outcome=CheckOutcome.UNKNOWN,
                details=(
                    "IPv4 observation unavailable." if ip is None
                    else "Provider metadata could not be retrieved or interpreted."
                ),
                evidence=str(exc),
                sensitive_evidence=True,
            )
        )

    try:
        ipv6 = _http_text("https://api6.ipify.org", timeout=5)
        if not _public_ip(ipv6, 6):
            raise ValueError("External IPv6 lookup returned a non-IPv6 address")
        findings.append(
            Finding(
                category="External",
                title="Public IPv6",
                control_id="EXT-003",
                status=ipv6,
                severity=Severity.MEDIUM,
                outcome=CheckOutcome.REVIEW,
                details=(
                    "A public IPv6 address was visible externally. Compare this with IPv4 "
                    "to detect split routing or IPv6 leak surfaces."
                ),
                sensitive=True,
            )
        )
    except Exception:
        findings.append(
            Finding(
                category="External",
                title="Public IPv6",
                status="Not detected or unavailable",
                execution=ExecutionState.ERROR,
                severity=Severity.INFO,
                outcome=CheckOutcome.UNKNOWN,
                details=(
                    "SCOPE could not detect a public IPv6 address through the external lookup. "
                    "This is inconclusive and does not prove that IPv6 egress is absent."
                ),
            )
        )

    return findings
