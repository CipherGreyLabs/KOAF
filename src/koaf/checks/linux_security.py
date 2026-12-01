"""Read kernel hardening settings without changing them."""

from pathlib import Path

from koaf.models import CheckOutcome, ExecutionState, Finding, Severity

_SETTINGS = (
    ("LNX-001", "Address space randomization", "kernel/randomize_va_space", {2}, {0, 1, 2},
     "Full ASLR is the reference setting. This does not verify individual binaries."),
    ("LNX-002", "Kernel log access", "kernel/dmesg_restrict", {1}, {0, 1},
     "Restricting kernel log access reduces disclosure to unprivileged processes."),
    ("LNX-003", "Kernel pointer disclosure", "kernel/kptr_restrict", {1, 2}, {0, 1, 2},
     "The configured restriction does not cover every source of kernel addresses."),
    ("LNX-004", "Protected symbolic links", "fs/protected_symlinks", {1}, {0, 1},
     "This setting restricts unsafe symlink following in sticky writable directories."),
    ("LNX-005", "Protected hard links", "fs/protected_hardlinks", {1}, {0, 1},
     "This setting restricts hard links to files owned by other users."),
)


def _read_setting(path: Path) -> int | None:
    try:
        # Fixed procfs paths only. These are small, read-only kernel values.
        with path.open(encoding="ascii") as stream:
            value = stream.read(33).strip()
        if len(value) > 32:
            return None
        return int(value)
    except (OSError, ValueError):
        return None


def check_endpoint() -> list[Finding]:
    findings = []
    for cid, title, relative, accepted, known, details in _SETTINGS:
        value = _read_setting(Path("/proc/sys") / relative)
        if value not in known:
            status = "Setting unavailable or unrecognized"
            severity = Severity.INFO
            outcome = CheckOutcome.UNKNOWN
            execution = ExecutionState.ERROR
        else:
            matches = value in accepted
            status = f"Configured value: {value}"
            severity = Severity.INFO if matches else Severity.MEDIUM
            outcome = CheckOutcome.PASS if matches else CheckOutcome.REVIEW
            execution = ExecutionState.COMPLETED
        findings.append(Finding(
            "Endpoint", title, status, severity, details,
            control_id=cid, outcome=outcome, execution=execution,
        ))
    return findings
