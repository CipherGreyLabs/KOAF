# Architecture and security notes

## Components

The CLI selects the platform collectors and passes their findings to the assessment engine. The same report model serves the terminal, JSON and browser dashboard.

Network, DNS, Firefox and host checks read local configuration. Windows also queries firewall profiles, Defender and BitLocker through PowerShell. Public IP and provider checks run only with `--external`.

The control catalog defines stable IDs. Missing observations remain in the report as unknown or skipped; controls that do not apply are excluded from coverage. Correlation notes are separate from primary findings.

## Data handling

Sensitive values are hidden in terminal and JSON output unless explicitly requested. The dashboard starts redacted and can be locked with `--redact`. It binds to 127.0.0.1, uses a random session path and does not load remote assets. Host and origin checks, connection limits and security headers reduce exposure to web pages. Other local processes are outside this isolation model.

File logging is optional. Linux uses descriptor-relative no-follow file opening. Windows logging inherits directory permissions. Reports should not be shared without checking their contents.

## Limits

- Network interface and route inventories do not establish which path an application actually uses.
- DNS configuration is not a DNS-leak test. Loopback resolvers may forward to multiple upstream servers.
- Stored Firefox preferences do not represent enterprise policy, browser defaults or live runtime state.
- A failed external lookup does not prove that egress is unavailable. Provider classification is based on metadata and can be wrong.
- The subprocess helper still captures command output in memory; command timeouts are not a complete resource limit.
- CI tests supported code paths but cannot represent every Windows edition, permission level or Kali network configuration.

## Before release

Review changes, verify CI on Windows and Linux, test the dashboard in both supported browsers, and check package installation. Verify default audits make no external requests or report writes. Use only redacted, fictional data in public test artifacts. Do not describe the tool as a certification or anonymity guarantee.
