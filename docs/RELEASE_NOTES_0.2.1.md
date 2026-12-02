# v0.2.1 release notes draft

v0.2.1 is unreleased. The installation instructions below apply once it is published.

This preview makes SCOPE a double-click desktop application on Windows. Opening
the portable executable without arguments starts the read-only assessment,
shows progress, and opens the local dashboard in the default browser. The
desktop host offers browser retry and session cleanup if startup needs
attention.

## Install

- **Windows installer:** Download `SCOPE-Setup-x64.exe`. It installs for the
  current user without administrator access and offers Start Menu and optional
  desktop shortcuts.
- **Windows portable:** Download `scope-windows-x64.exe` and double-click it.
  The console companion `scope-cli-x64.exe` supports automation.
- **Linux or Windows with Python 3.10+:** Check the wheel against
  `SHA256SUMS-python`, then install it in an activated virtual environment with
  `python -m pip install scope_assessment-0.2.1-py3-none-any.whl`.

Verify each Windows executable against `SHA256SUMS-windows` and the SCOPE
signing policy before running it. Publication requires valid, timestamped
Authenticode signatures. External lookups are opt-in. Reports describe observed
settings and may contain unknown results.

See the [code signing policy](https://github.com/CipherGreyLabs/SCOPE/blob/main/docs/CODE_SIGNING.md)
and [security notes](https://github.com/CipherGreyLabs/SCOPE/blob/main/SECURITY.md).
