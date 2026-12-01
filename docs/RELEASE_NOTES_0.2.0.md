SCOPE reviews local security and privacy settings on Windows and Linux. Its 35
controls cover network interfaces, DNS, host identity, browser settings, Linux
kernel hardening and Windows endpoint configuration.

## Install

- **Windows x64:** Download `scope-windows-x64.exe` and check its hash against
  `SHA256SUMS-windows` before running it. The executable is unsigned.
- **Linux or Windows with Python 3.10+:** In an activated virtual environment,
  run `python -m pip install scope_assessment-0.2.0-py3-none-any.whl`.
  The source archive is also available. Check both downloads against
  `SHA256SUMS-python`.

Run `scope --audit` for terminal output, `scope --audit --json` for a JSON report
or `scope --gui --redact` for a loopback dashboard with reveal disabled. For the
standalone executable, replace `scope` with `.\scope-windows-x64.exe` in
PowerShell. The legacy `koaf` command still works with the Python package.

## Preview limitations

Run as an ordinary user. Missing tools, permissions and unobserved settings can
produce unknown results. Browser checks read selected stored settings. External
lookups are disabled by default and may be unavailable when enabled. Redaction
covers known sensitive fields and is not a data-loss prevention guarantee.
Findings are configuration observations and do not certify system security or
anonymity. See [SECURITY.md](https://github.com/CipherGreyLabs/SCOPE/blob/main/SECURITY.md)
for the security model and further limitations.
