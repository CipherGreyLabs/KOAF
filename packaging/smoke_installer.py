"""Install, launch through the Start Menu shortcut, and uninstall SCOPE."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from smoke_gui import WINDOW_PREFIX, _close_window, _windows


def _wait_for_absence(path: Path, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not path.exists():
            return
        time.sleep(0.25)
    raise AssertionError(f"Path was not removed: {path.name}")


def main() -> None:
    installer = str(Path(sys.argv[1]).resolve())
    install_dir = Path(tempfile.mkdtemp(prefix="SCOPE Installation ü "))
    start_menu = (
        Path(os.environ["APPDATA"])
        / "Microsoft/Windows/Start Menu/Programs/SCOPE/SCOPE.lnk"
    )
    desktop = Path(os.environ["USERPROFILE"]) / "Desktop/SCOPE.lnk"
    try:
        installed = subprocess.run(
            [
                installer,
                "/VERYSILENT",
                "/SUPPRESSMSGBOXES",
                "/NORESTART",
                "/SP-",
                "/CURRENTUSER",
                f"/DIR={install_dir}",
                "/TASKS=desktopicon",
            ],
            timeout=120,
            check=False,
        )
        assert installed.returncode == 0
        assert (install_dir / "scope-windows-x64.exe").is_file()
        assert (install_dir / "scope-cli-x64.exe").is_file()
        assert start_menu.is_file()
        assert desktop.is_file()

        os.startfile(str(start_menu))  # type: ignore[attr-defined]
        deadline = time.monotonic() + 60
        running = None
        while time.monotonic() < deadline:
            windows = [title for _window, title in _windows()]
            if any(title.startswith(WINDOW_PREFIX) for title in windows):
                running = True
                break
            time.sleep(0.25)
        assert running, "Installer shortcut did not launch SCOPE"
        _close_window()
        time.sleep(1)

        uninstaller = install_dir / "unins000.exe"
        assert uninstaller.is_file()
        removed = subprocess.run(
            [str(uninstaller), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"],
            timeout=120,
            check=False,
        )
        assert removed.returncode == 0
        _wait_for_absence(install_dir, timeout=30)
        _wait_for_absence(start_menu, timeout=15)
        _wait_for_absence(desktop, timeout=15)
        print("Per-user install, Start Menu and desktop shortcuts, launch and uninstall passed")
    finally:
        _close_window()
        if start_menu.exists():
            start_menu.unlink()
        if desktop.exists():
            desktop.unlink()


if __name__ == "__main__":
    main()
