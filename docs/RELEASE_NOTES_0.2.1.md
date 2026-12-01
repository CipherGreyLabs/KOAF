This preview adds Windows executable metadata and a SCOPE application icon.
It preserves the read-only local assessment, default redaction, and the
legacy `koaf` command.

## Install

- **Windows x64:** Download `scope-windows-x64.exe`. Check its hash against
  `SHA256SUMS-windows` and verify its Authenticode signature.
- **Linux or Windows with Python 3.10+:** Check the wheel against
  `SHA256SUMS-python`, then install it in an activated virtual environment with
  `python -m pip install scope_assessment-0.2.1-py3-none-any.whl`.

Run `scope --audit` for terminal output or `scope --gui --redact` for the
local dashboard. On Windows, the standalone executable accepts the same
arguments. External lookups are opt-in. Reports describe observed settings
and may contain unknown results.

See the [code signing policy](https://github.com/CipherGreyLabs/SCOPE/blob/main/docs/CODE_SIGNING.md)
and [security notes](https://github.com/CipherGreyLabs/SCOPE/blob/main/SECURITY.md).
