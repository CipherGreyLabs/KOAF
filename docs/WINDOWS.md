# SCOPE for Windows

## v0.2.0 Public Preview

Download `scope-windows-x64.exe` and `SHA256SUMS-windows` from the [v0.2.0 release](https://github.com/CipherGreyLabs/SCOPE/releases/tag/v0.2.0). Verify the SHA-256 hash before running the unsigned executable. The preview has no installer and requires a command-line argument. Double-clicking it closes the console without opening a dashboard.

From PowerShell in the download folder, run as an ordinary user.

```powershell
Get-FileHash .\scope-windows-x64.exe -Algorithm SHA256
.\scope-windows-x64.exe --gui --redact
```

Compare the hash against `SHA256SUMS-windows` before running the second command. The dashboard opens in your browser and stays on this computer. For terminal output use `--audit`, or add `--json` for a JSON report. Delete the downloaded executable to remove it.

The release also includes a Python 3.10+ wheel. Verify it against `SHA256SUMS-python`, then install it in an active virtual environment with `python -m pip install scope_assessment-0.2.0-py3-none-any.whl`. Run `scope --gui --redact` to open the dashboard.

## Upcoming v0.2.1

The upcoming portable launcher opens the dashboard on double-click and shows startup progress and recovery options. The per-user installer adds a Start Menu shortcut, offers an optional desktop shortcut, and supports removal through Windows Settings. The separate console executable supports automation. These builds are release candidates. Public downloads require [trusted signing](CODE_SIGNING.md) and release qualification.

The [Microsoft Store candidate](store/PACKAGING.md) uses MSIX and has separate installation, identity and certification requirements.
