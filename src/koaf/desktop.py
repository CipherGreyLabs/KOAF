"""GUI-first entry point used by the Windows desktop executable."""

from __future__ import annotations

import sys
from collections.abc import Callable
from dataclasses import dataclass

from koaf import __version__, windows_app


@dataclass(frozen=True)
class DesktopOptions:
    external_enabled: bool = False
    no_browser: bool = False
    redaction_locked: bool = False
    show_version: bool = False


def parse_desktop_args(argv: list[str]) -> DesktopOptions:
    supported = {"--external", "--no-browser", "--redact", "--version"}
    unknown = [argument for argument in argv if argument not in supported]
    if unknown:
        raise ValueError("Unsupported desktop option")
    return DesktopOptions(
        external_enabled="--external" in argv,
        no_browser="--no-browser" in argv,
        redaction_locked="--redact" in argv,
        show_version="--version" in argv,
    )


def main(
    argv: list[str] | None = None,
    *,
    launch: Callable[..., int] | None = None,
) -> int:
    """Open the desktop app with default settings when no arguments are supplied."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    try:
        options = parse_desktop_args(arguments)
    except ValueError:
        windows_app.show_message(
            "This is the SCOPE desktop application. "
            "Use scope-cli-x64.exe for command-line options.",
            error=True,
        )
        return 2
    if options.show_version:
        windows_app.show_message(f"SCOPE {__version__}")
        return 0
    runner = windows_app.run_windowed if launch is None else launch
    return runner(
        external_enabled=options.external_enabled,
        no_browser=options.no_browser,
        redaction_locked=options.redaction_locked,
    )


if __name__ == "__main__":
    raise SystemExit(main())
