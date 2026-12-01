# SCOPE for Windows

Download either the portable `scope-windows-x64.exe` or `SCOPE-Setup-x64.exe`.
No Python installation or administrator access is required.

The portable executable is self-contained. Double-click it to run the assessment
and open the local dashboard in the default browser. A small SCOPE window shows
startup progress and remains available for reopening the dashboard or ending
the local session. The dashboard stays bound to loopback and sensitive report
values remain hidden by default.

The installer places SCOPE in the current user's local application folder and
creates a Start Menu shortcut. A desktop shortcut is optional. Uninstall SCOPE
from Windows Settings, Apps, or Installed apps.

For automation, the package includes `scope-cli-x64.exe`. It exposes the original
CLI behavior, including `--audit`, `--json`, `--strict`, `--external` and
`--show-sensitive`. The Python wheel also provides the `scope` command.

If the default browser does not open, the SCOPE window offers a retry action.
Closing that window ends the local dashboard session and releases its resources.
