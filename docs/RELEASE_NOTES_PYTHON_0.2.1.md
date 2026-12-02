# SCOPE v0.2.1 Python preview

The Python wheel and source distribution run on Windows and Linux with
Python 3.10 or later. SCOPE inspects local security and privacy settings.
External lookups require explicit opt-in. Reports hide sensitive values
by default and mark unavailable evidence as unknown.

Download the wheel and `SHA256SUMS` from this release. Compare the wheel's
SHA-256 digest with its entry in that file before installing. Use
`Get-FileHash -Algorithm SHA256` on Windows or `sha256sum` on Linux.

Create and activate a virtual environment, then run:

```text
python -m pip install scope_assessment-0.2.1-py3-none-any.whl
scope --version
scope --audit
scope --gui
```

The dashboard opens in your browser and uses a private loopback session.
Close SCOPE when you finish. Standalone Windows downloads and Microsoft
Store distribution have separate qualification and publication gates.
