# Architecture and security notes

## Components

The CLI selects the platform collectors and passes their findings to the assessment engine. The same report model serves the terminal, JSON and browser dashboard.

Network, DNS, Firefox and host checks read local configuration. Linux also reads selected kernel hardening settings from procfs. Windows queries firewall profiles, Defender, BitLocker, UAC, SMBv1 server settings and Secure Boot through PowerShell. Public IP and provider checks run only with `--external`. Local browser policy inventory records only selected key names; DNS routing and encryption configuration does not establish actual query paths.

The control catalog defines stable IDs. Missing observations remain in the report as unknown or skipped; controls that do not apply are excluded from coverage. Correlation notes are separate from primary findings.

## Data handling

Sensitive values are hidden in terminal and JSON output unless explicitly requested. The dashboard starts redacted and can be locked with `--redact`. It binds to 127.0.0.1, uses a random session path and does not load remote assets. Host and origin checks, connection limits and security headers reduce exposure to web pages. Repeat audits require an empty same-origin POST to the private session path with an action header. Only one audit runs at a time. The previous report remains available until the new one completes. History stores up to ten summaries and the latest comparison of control states, not raw evidence. Saved redacted reports can be compared in the browser; imports are size-limited and reduced to control IDs and enum states. No file is sent to the server. Other local processes are outside this isolation model.

File logging is optional. Linux uses descriptor-relative no-follow file opening. Windows creates new files with a protected access list for the current token user and SYSTEM. Reports should not be shared without checking their contents.

## Limits

- Network interface and route inventories do not establish which path an application actually uses.
- DNS configuration is not a DNS-leak test. Loopback resolvers may forward to multiple upstream servers.
- Endpoint policy matches are not proof that every process or security control is effective.
- Firefox custom profile paths outside the standard root, linked components and non-fixed Windows drives are rejected. This is path validation, not race-free filesystem isolation.
- Stored Firefox preferences do not represent enterprise policy, browser defaults or live runtime state.
- A failed external lookup does not prove that egress is unavailable. Provider classification is based on metadata and can be wrong.
- The command helper caps combined captured output at 2 MB. On Linux it uses fixed system paths for network commands and terminates the process group on timeout or output overflow. Windows starts collectors suspended, assigns them to a kill-on-close Job Object and then resumes them. Optional external lookups use disposable workers with a five-second response deadline and bounded cleanup. Neither mechanism is an arbitrary-code sandbox.
- CI includes an offline non-root Kali container, not a desktop or VM. The Windows runner does not establish behavior for every Windows edition or permission level.

## Before release

Review changes, verify CI on Windows and Linux, test the dashboard in both supported browsers, and check package installation. Verify default audits make no external requests or report writes. Use only redacted, fictional data in public test artifacts. Do not describe the tool as a certification or anonymity guarantee.
