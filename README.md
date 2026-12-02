# SCOPE

**Security Configuration & Operational Privacy Evaluation**

<picture>
  <source media="(max-width: 600px)" srcset="docs/brand/github-readme-mobile.png">
  <img src="docs/brand/github-readme.png" alt="SCOPE by CipherGreyLabs. Inspect, assess, report.">
</picture>

SCOPE is a read-only security and privacy assessment tool for Windows and Linux. It is intended for security practitioners, IT administrators and anyone reviewing their own workstation. Use it to spot DNS or browser policy drift, review endpoint settings, and compare two local assessments. Its 35 controls span both platforms. Each run distinguishes observed settings, unavailable evidence and controls that do not apply.

## Dashboard

![SCOPE dashboard showing redacted findings and assessment coverage](docs/images/dashboard.png)

The dashboard screenshot shows the running application with fictional test findings.

## Available now · v0.2.0 Public Preview

Download the [v0.2.0 Public Preview](https://github.com/CipherGreyLabs/SCOPE/releases/tag/v0.2.0). It includes a Windows x64 command-line executable and Python distributions for Windows and Linux.

- **Windows x64:** The unsigned preview executable requires explicit commands. Double-clicking it closes the console without opening the dashboard. See the [Windows guide](docs/WINDOWS.md) for the exact commands and checksum instructions.
- **Windows or Linux with Python 3.10+:** Download the wheel and verify it against `SHA256SUMS-python`. In an active virtual environment, run `python -m pip install scope_assessment-0.2.0-py3-none-any.whl`, then `scope --audit` for terminal output or `scope --gui --redact` for the local dashboard. The legacy `koaf` command still works. The package is distributed through GitHub Releases.

## Upcoming · v0.2.1

v0.2.1 is unreleased. The [Python preview installation instructions](docs/RELEASE_NOTES_PYTHON_0.2.1.md) cover Windows and Linux when the wheel becomes available.

The standalone Windows candidate adds a desktop launcher, a per-user installer, and a separate console executable. Publication requires trusted, timestamped Authenticode signatures and release qualification. See the [changelog](CHANGELOG.md) and [code signing policy](docs/CODE_SIGNING.md).

## Supported checks

| Check | Linux | Windows |
| --- | --- | --- |
| Network interfaces and routes | iproute2 | NetAdapter and NetTCPIP |
| IPv6 addresses | iproute2 | NetTCPIP |
| DNS configuration | resolv.conf and resolvectl | DNS Client |
| Firefox preferences | Local profile | Local profile |
| Chrome, Edge and Firefox managed policy keys | Selected policy files | Registry and Firefox policy files |
| DNS routing and encryption settings | resolvectl | NRPT and DoH mappings |
| Host identity | Hostname and machine-ID presence | Hostname |
| Firewall, Defender, BitLocker | Not applicable | PowerShell |
| Kernel hardening (ASLR, log access, pointer and link restrictions) | procfs | Not applicable |
| UAC, SMBv1 server setting, Secure Boot | Not applicable | PowerShell |
| Public IP and provider | Opt-in | Opt-in |

Run SCOPE as an ordinary user. Some Windows cmdlets require additional permissions or features. SCOPE reports unavailable evidence as unknown. CI covers native Windows and an offline, non-root Kali container. The release checklist also requires a representative Kali desktop or VM review.

## Reports and privacy

- Terminal and JSON reports hide sensitive values by default. Use `--show-sensitive` only when you need the original values.
- The GUI starts redacted. The Windows desktop app can reveal selected values
  in the local dashboard. Add `--redact` to lock that action for the session.
- The dashboard runs on loopback with bundled assets. Its private session URL is not intended for sharing.
- External requests to ipify and ipinfo require `--external`. These services receive the IP address visible to them; the system's proxy settings may affect the observation.
- No reports or logs are written automatically. `--log-file` enables local diagnostics; Windows creates a new log with an explicit user and SYSTEM access list. Linux uses a no-follow file handle.
- Use `--strict` in CLI automation to return exit 3 for selected unknown controls or no evaluated controls, or exit 4 for review/fail outcomes (takes precedence). Default exit behavior is unchanged.
- Control IDs, outcomes and execution states are included in JSON. Coverage separates selected, attempted, observed and evaluated controls from opt-outs. The legacy applicable-control totals are retained. Correlation notes are not counted as separate risks.
- Run another audit from the dashboard. Progress is measured by completed check groups. The last report remains visible during the audit. The last ten summaries and the most recent control-state comparison stay in memory; no report is saved automatically.
- Save a redacted JSON report and select it as a baseline in a later dashboard session. Only recognized control states are retained in the page. Reports must have matching platform and external-check scope.
- The dashboard supports search, filters by severity, outcome and execution state, coverage by category, JSON export and printing to PDF.

Endpoint checks compare selected settings with reference values. A pass applies only to that setting, not the entire system. SCOPE does not modify system settings or establish that a VPN, DNS configuration or browser policy provides anonymity. Firefox checks report stored preferences, not live policy. Provider classification is heuristic.

## Development

```bash
python -m pip install -e ".[dev]"
python -m pytest --cov=koaf --cov-branch --cov-report=term-missing
ruff check .
```

CI runs on Linux and Windows, with Chromium and Firefox dashboard tests and an offline Kali container check. See [the roadmap](docs/ROADMAP.md) and [security notes](docs/SECURITY_ARCHITECTURE_REVIEW.md) for limitations.

[MIT license](LICENSE). [Brand assets and usage](docs/brand/GUIDELINES.md).
