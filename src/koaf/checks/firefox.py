"""Firefox privacy preference checks."""

import configparser
import os
import platform
import re
import stat
from pathlib import Path

from koaf.models import CheckOutcome, Finding, Severity

_PREF_LINE = re.compile(
    r'^\s*user_pref\(\s*"([^"]+)"\s*,\s*([^)]*?)\s*\)\s*;',
    re.MULTILINE,
)
_DOH_MODES = {"0": "Default", "2": "DoH first", "3": "DoH only", "5": "Explicitly off"}


def _parse_prefs(text: str) -> dict[str, str]:
    """Extract active user_pref assignments; later values override earlier ones."""
    # Preserve quoted strings while removing JS comments.
    tokens = re.compile(r'"(?:\\.|[^"\\])*"|/\*.*?(?:\*/|\Z)|//[^\n]*', re.DOTALL)
    text = tokens.sub(lambda m: m.group(0) if m.group(0).startswith('"') else "\n", text)
    return {match.group(1): match.group(2).strip() for match in _PREF_LINE.finditer(text)}


def _local_path(path: Path) -> bool:
    """Reject remote roots and linked path components before opening a file."""
    path = path.absolute()
    if ".." in path.parts or not path.anchor:
        raise ValueError("Unsupported profile path")
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        drive_type = ctypes.WinDLL("kernel32").GetDriveTypeW
        drive_type.argtypes = [wintypes.LPCWSTR]
        drive_type.restype = wintypes.UINT
        if path.drive.startswith("\\\\") or drive_type(path.anchor) != 3:
            raise ValueError("Profile or policy path is not on a local fixed drive")
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current = current / part
        try:
            meta = current.lstat()
        except FileNotFoundError:
            return False
        if stat.S_ISLNK(meta.st_mode) or (
            getattr(meta, "st_file_attributes", 0) & 0x400
        ):
            raise ValueError("Linked profile or policy path")
    return True


def _open_posix_file(path: Path) -> int:
    """Walk every directory using handles; never follow linked components."""
    path = path.absolute()
    if not path.anchor or ".." in path.parts or len(path.parts) < 2:
        raise ValueError("Unsupported profile path")
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory = os.open(path.anchor, directory_flags)
    try:
        for part in path.parts[1:-1]:
            child = os.open(part, directory_flags, dir_fd=directory)
            os.close(directory)
            directory = child
        return os.open(
            path.name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory,
        )
    finally:
        os.close(directory)


def _read_prefs(path: Path) -> str:
    if not _local_path(path):
        raise FileNotFoundError("Preference file unavailable")
    if os.name == "posix":
        fd = _open_posix_file(path)
    elif os.name == "nt":
        from koaf.winfiles import open_local_file

        fd = open_local_file(path)
    else:
        raise ValueError("Safe file inspection is not supported on this platform")
    with os.fdopen(fd, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError("Not a regular preference file")
        if getattr(metadata, "st_file_attributes", 0) & 0x400:
            raise ValueError("Reparse point in preference file")
        payload = stream.read(4_000_001)
    if len(payload) > 4_000_000:
        raise ValueError("Firefox preference file exceeds audit size limit")
    return payload.decode("utf-8", errors="replace")


def _select_profile(base: Path, profiles: list[Path]) -> Path | None:
    config = configparser.ConfigParser(interpolation=None)
    ini = base / "profiles.ini"
    if _local_path(ini) and ini.is_file():
        config.read_string(_read_prefs(ini))
        defaults = []
        sections = config.sections()
        if len(sections) > 256:
            raise ValueError("Firefox profile configuration exceeds audit limit")
        installed = {
            config.get(section, "Default")
            for section in sections
            if section.startswith("Install") and config.has_option(section, "Default")
        }
        if installed:
            if len(installed) != 1:
                return None
            raw, = installed
            candidate = base / raw
            if not raw or not candidate.absolute().is_relative_to(base.absolute()):
                raise ValueError("Profile outside the supported local directory")
            return candidate if _local_path(candidate / "prefs.js") and (
                candidate / "prefs.js"
            ).is_file() else None
        for section in sections:
            if not section.startswith("Profile"):
                continue
            if config.get(section, "Default", fallback="") != "1":
                continue
            raw = config.get(section, "Path", fallback="")
            if not raw:
                continue
            relative = config.get(section, "IsRelative", fallback="1") == "1"
            candidate = base / raw if relative else Path(raw)
            if not candidate.absolute().is_relative_to(base.absolute()):
                raise ValueError("Profile outside the supported local directory")
            if _local_path(candidate / "prefs.js") and (candidate / "prefs.js").is_file():
                defaults.append(candidate)
        if defaults:
            return defaults[0] if len(set(defaults)) == 1 else None
    return profiles[0] if len(profiles) == 1 else None


def check_firefox() -> list[Finding]:
    """Inspect Firefox preferences without editing any profile files."""
    findings: list[Finding] = []
    base = (
        Path(os.environ.get("APPDATA", str(Path.home() / "AppData/Roaming")))
        / "Mozilla" / "Firefox" if platform.system() == "Windows"
        else Path.home() / ".mozilla" / "firefox"
    )

    if not _local_path(base):
        return [
            Finding(
                category="Browser",
                title="Firefox profile",
                control_id="BRW-001",
                status="No Firefox profile directory found",
                severity=Severity.INFO,
                outcome=CheckOutcome.UNKNOWN,
                details="Firefox may not be installed or has not been launched yet.",
            )
        ]

    roots = [base, base / "Profiles"]
    profiles = []
    visited = 0
    for root in roots:
        if not _local_path(root) or not root.is_dir():
            continue
        for candidate in root.iterdir():
            visited += 1
            if visited > 256:
                raise ValueError("Firefox profile inventory exceeds audit limit")
            if (_local_path(candidate) and candidate.is_dir()
                    and _local_path(candidate / "prefs.js")
                    and (candidate / "prefs.js").is_file()):
                profiles.append(candidate)
    profile = _select_profile(base, profiles)
    if not profiles and profile is None:
        return [
            Finding(
                category="Browser",
                title="Firefox profile",
                status="Profile directory found, but no prefs.js found",
                severity=Severity.INFO,
                outcome=CheckOutcome.UNKNOWN,
                details="Firefox profile appears incomplete or not initialized.",
            )
        ]

    if profile is None:
        return [Finding(
            "Browser", "Firefox profile", "Default profile unresolved",
            Severity.INFO, "No profile was guessed.", outcome=CheckOutcome.UNKNOWN,
            control_id="BRW-001",
        )]
    prefs_text = _read_prefs(profile / "prefs.js")
    user_js = profile / "user.js"
    user_text = _read_prefs(user_js) if _local_path(user_js) else ""
    prefs = _parse_prefs(prefs_text)
    startup_prefs = _parse_prefs(user_text)

    findings.append(
        Finding(
            category="Browser",
            title="Firefox profile",
            status=profile.name,
            severity=Severity.INFO,
            outcome=CheckOutcome.INFO,
            details="Firefox profile selected for privacy preference audit.",
            sensitive=True,
        )
    )

    checks = [
        (
            "BRW-002",
            "privacy.resistFingerprinting",
            "true",
            "Firefox fingerprinting resistance",
            "Expected Firefox preference: privacy.resistFingerprinting = true.",
        ),
        (
            "BRW-003",
            "media.peerconnection.enabled",
            "false",
            "Firefox WebRTC exposure",
            "Reference preference: media.peerconnection.enabled = false; this disables WebRTC.",
        ),
        (
            "BRW-004",
            "toolkit.telemetry.enabled",
            "false",
            "Firefox telemetry",
            "Expected Firefox preference: toolkit.telemetry.enabled = false.",
        ),
        (
            "BRW-005",
            "network.trr.mode",
            None,
            "Firefox DNS-over-HTTPS mode",
            "Stored Firefox preference only. Actual DNS transport can vary by policy and query.",
        ),
        (
            "BRW-006",
            "privacy.trackingprotection.enabled",
            "true",
            "Firefox tracking protection",
            "Expected privacy.trackingprotection.enabled = true.",
        ),
        (
            "BRW-007",
            "dom.security.https_only_mode",
            "true",
            "Firefox HTTPS-Only mode",
            "Expected dom.security.https_only_mode = true.",
        ),
        (
            "BRW-008",
            "webgl.disabled",
            "true",
            "Firefox WebGL exposure",
            "Reference preference: webgl.disabled = true; this can break web applications.",
        ),
        (
            "BRW-009",
            "media.navigator.enabled",
            "false",
            "Firefox media device enumeration",
            "Expected media.navigator.enabled = false to reduce device enumeration.",
        ),
    ]

    for control_id, key, expected, title, details in checks:
        configured = prefs.get(key)
        if key in startup_prefs and startup_prefs[key] != configured:
            status = "Startup override differs from stored preference"
            severity = Severity.INFO
            outcome = CheckOutcome.UNKNOWN
            details += " The next startup may apply a different value."
        elif configured is None:
            status = "Not explicitly set"
            severity = Severity.INFO
            outcome = CheckOutcome.UNKNOWN
        elif expected is None:
            status = _DOH_MODES.get(configured, "Stored DoH mode unrecognized")
            severity = Severity.INFO
            outcome = CheckOutcome.INFO if configured in _DOH_MODES else CheckOutcome.UNKNOWN
        elif configured not in {"true", "false"}:
            status = "Stored preference has an unexpected type"
            severity = Severity.INFO
            outcome = CheckOutcome.UNKNOWN
        elif configured == expected:
            status = "Configured as recommended"
            severity = Severity.LOW
            outcome = CheckOutcome.PASS
            details += " This matches the stored preference, not the live browser policy."
        else:
            status = "Present with different value"
            severity = Severity.MEDIUM
            outcome = CheckOutcome.REVIEW

        findings.append(
            Finding(
                category="Browser",
                title=title,
                control_id=control_id,
                status=status,
                severity=severity,
                outcome=outcome,
                details=details,
            )
        )

    return findings
