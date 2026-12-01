# SCOPE

**Security Configuration & Operational Privacy Evaluation**

SCOPE (formerly KOAF) is an open-source, read-only endpoint security and privacy assessment framework for Windows and Linux.

It inventories local network configuration, DNS, Firefox preferences, host identity and, on Windows, selected firewall, Microsoft Defender and BitLocker settings. It distinguishes observations, review items, unknown results and controls that do not apply. It does not certify security, guarantee anonymity, or change system configuration.

## Quick start

Python 3.10+ is required. The GitHub repository currently retains its historical KOAF name.

```bash
git clone https://github.com/CipherGreyLabs/KOAF.git
cd KOAF
python -m venv .venv
```

Activate on Linux: `source .venv/bin/activate`. On Windows PowerShell, use `.venv\Scripts\Activate.ps1` or run `.venv\Scripts\python.exe` directly.

```bash
python -m pip install .
scope --version
scope --audit --redact
scope --gui --redact
scope --audit --json --redact
```

The previous `koaf` command and Python import namespace remain compatibility aliases. Distribution name: `scope-assessment` (local installation; no PyPI publication is claimed).

## Platform scope

| Control family | Linux | Windows |
| --- | --- | --- |
| Network inventory, IPv4 routes, IPv6 | iproute2 JSON, text fallback | NetTCPIP / NetAdapter |
| DNS configuration | resolv.conf, resolvectl | DNS Client |
| Firefox preferences | Local profile files | APPDATA Firefox profile files |
| Host identity | Hostname, machine-ID presence | Hostname only |
| Firewall, Defender, BitLocker | Not applicable | Read-only PowerShell queries |
| External visibility | Opt-in only | Opt-in only |
| Local dashboard and JSON | Shared | Shared |

Run without elevation. A missing command, unavailable feature or insufficient permission must remain unknown, not imply a pass. Windows collectors are development-stage until validated on native Windows; Linux container results do not prove every desktop or VM configuration.

## Privacy and interpretation

- Local-only audits by default; `--external` opts into third-party public IP and provider lookups (ipify and ipinfo).
- No automatic remediation, identifier modification, telemetry or background upload.
- The GUI uses a loopback-only browser session, bundled assets and redacted display by default. `--redact` locks the GUI report to redacted values.
- The terminal and JSON require `--redact` when sharing output. Explicit `--log-file` enables local diagnostics. Linux logs use a bounded, no-follow file handle; Windows log privacy depends on local ACLs. The GUI's Print / PDF action prints the current view through the browser.
- The report schema includes stable control IDs, severity, outcome and execution state. Coverage counts planned applicable controls, including unavailable results, and excludes correlation notes and platform-inapplicable controls.
- Network observations do not establish actual application routing, DNS query paths or VPN effectiveness. Firefox preference observations do not establish effective runtime policy. Provider classification is heuristic.

## Development

```bash
python -m pip install -e ".[dev]"
python -m pytest
ruff check .
```

CI runs Python tests, lint, dependency auditing, static security checks, wheel inspection, clean-wheel installation, Chromium and Firefox interaction tests and a Windows native smoke job. See the [roadmap](docs/ROADMAP.md) for implemented scope and remaining release gates.

## License

MIT. Developed by CipherGrey Labs. Use on systems you own or are authorized to assess.
