# SCOPE Microsoft Store listing

**Product name** SCOPE (subject to Partner Center reservation)

**Short description** Review local security and privacy settings from one browser dashboard.

**Description**

SCOPE runs a read-only assessment of your PC. Review network and DNS
configuration, selected browser settings, and Windows controls such as the
firewall, Defender, BitLocker, UAC, SMBv1 and Secure Boot. SCOPE explains
what it observed and identifies checks for which evidence was unavailable.

The dashboard opens in your browser and stays on your computer. Sensitive
identifiers are hidden by default. You can export a report as JSON and
compare it with a previous redacted report. External IP and provider lookups
are optional.

**Features**

- Local, read-only security and privacy checks.
- Dashboard with evidence, execution status and redaction controls.
- Redacted JSON export and local baseline comparison.
- Console access through the `scope-msix-cli.exe` alias.

**Category** Utilities & tools

**Language** English (United States)

**System requirements** Windows 10 version 2004 or later, or Windows 11,
on x64, with a current desktop browser. Some controls depend on Windows
edition, firmware and account permissions. S mode is outside the supported
configuration because SCOPE uses Windows PowerShell collectors.

**Screenshot** `dashboard.png` (1440 × 900). Caption: Review findings by
category, severity and control outcome. The screenshot uses fictional data.

**Tile icon** `StoreIcon.png` (300 × 300).

**Privacy policy** https://github.com/CipherGreyLabs/SCOPE/blob/main/docs/store/PRIVACY.md

**Support** https://github.com/CipherGreyLabs/SCOPE/issues

**Website** https://github.com/CipherGreyLabs/SCOPE

**Certification notes** SCOPE uses the restricted `runFullTrust` capability
to run its desktop launcher, start read-only Windows PowerShell collectors,
and serve its dashboard over loopback for the user's browser. Run from the
Start menu as a standard user. The desktop window closes the server on
exit. Leave optional external lookups disabled for offline review.

Partner Center supplies the package identity and publisher. The account
owner must provide the required account, legal, pricing, availability and
age-rating information in Partner Center and submit the package for
review.
