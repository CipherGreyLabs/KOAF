# SCOPE

**Security Configuration & Operational Privacy Evaluation**

<picture>
  <source media="(max-width: 600px)" srcset="docs/brand/github-readme-mobile.png">
  <img src="docs/brand/github-readme.png" alt="SCOPE by CipherGreyLabs. Inspect, assess, report.">
</picture>

SCOPE is a read-only security and privacy assessment tool for Windows and Linux. Use it to review a workstation's network, DNS, browser and endpoint settings or compare two local assessments. Its 35 controls span both platforms. Each run distinguishes observed settings, unavailable evidence and controls that do not apply.

## Dashboard

![SCOPE dashboard showing redacted findings and assessment coverage](docs/images/dashboard.png)

The dashboard screenshot shows the running application with fictional test findings.

## Install

For Windows, download the portable executable or installer from [GitHub
Releases](https://github.com/CipherGreyLabs/SCOPE/releases). Double-click SCOPE
to start the assessment and open the local dashboard. See the
[Windows guide](docs/WINDOWS.md) for portable, installer and command-line use.

For Python 3.10 or later, install the wheel in a virtual environment.

To install from source:

```bash
git clone https://github.com/CipherGreyLabs/SCOPE.git
cd SCOPE
python -m venv .venv
```

Activate the environment with `source .venv/bin/activate` on Linux or `.venv\Scripts\Activate.ps1` in Windows PowerShell.

```bash
python -m pip install .
scope --audit
scope --audit --json
scope --audit --json --strict
scope --gui --redact
```

The previous `koaf` command still works. The Windows bundle also includes
`scope-cli-x64.exe`, which provides the same command-line options without
requiring Python. The local package is named `scope-assessment`; it is not
published on PyPI.

For Windows automation, run `scope-cli-x64.exe --audit --json` or
`scope-cli-x64.exe --audit --json --strict`. The desktop executable opens the
dashboard by default.

To uninstall a Python installation, run `python -m pip uninstall scope-assessment`
in the environment where you installed it. To remove the standalone executable,
delete the downloaded file.

CI also builds a Windows desktop executable, console client, per-user installer
and Python wheel/source archive as downloadable candidate artifacts. Build
dependencies are pinned. The v0.2.0 preview executable is unsigned. See the
[code signing policy](docs/CODE_SIGNING.md) and [release
checklist](docs/RELEASE_CANDIDATE.md).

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
