# Changelog

## v0.2.1 (unreleased)

- Treat conflicting collector observations as unknown and require matching
  control catalogs for dashboard baseline imports.
- Clear the dashboard report and baseline when its session ends.
- Use one version across the package, application and Windows release builds.
- Verify clean wheel and source installations on Linux and Windows against
  the checksums and provenance of the exact main commit.
- Add Windows executable identity, version metadata and the SCOPE icon.
- Open the local dashboard automatically when the Windows desktop app starts
  without arguments.
- Add a graphical startup and recovery window, including browser retry and
  single-instance handling.
- Provide a separate Windows console client for CLI and automation workflows.
- Add a per-user Windows installer with Start Menu integration, an optional
  desktop shortcut and clean uninstallation.
- Suppress console windows for read-only Windows collector processes.
- Require a trusted, timestamped Authenticode signature for publication.

## v0.2.0 (public preview)

### Fixes

- Use fixed Linux command paths and terminate process groups on command failure or timeout.
- Reject linked or out-of-directory Firefox profile paths and non-local Windows policy paths.
- Reject non-public IP responses; release raw findings before opening a locked dashboard.
- Separate selected, observed and evaluated coverage and check baseline platform and scope.
- Pin release build dependencies and verify exact artifact sets before publishing a draft.

- Limit combined command output and enforce command deadlines.
- Create Windows logs with a protected DACL and cap individual log files at 500,000 bytes.
- Treat incomplete Windows security status as unknown.
- Add an offline, non-root Kali container test.

- Hide sensitive terminal and JSON values by default; add `--show-sensitive`.
- Exclude inapplicable and duplicate controls from assessment totals.
- Correct DNS stub coverage, Windows Boolean interpretation and external provider error messages.
- Limit simultaneous dashboard connections and reject malformed or cross-site requests.
- Escape terminal control characters and update project documentation.

### Features

- Inspect local Chrome, Edge and Firefox policy keys and resolver routing/encryption settings.
- Compare a saved redacted JSON report with the current audit in the browser.
- Build Windows executable and Python distribution artifacts with checksums and dependency SBOM.

- Run repeat audits from the dashboard with group progress and a ten-entry in-memory summary history.
- Compare control outcomes, severity and execution state between consecutive completed audits.

- Add five Linux kernel configuration checks and three Windows platform security checks.
- Show coverage by category and filter dashboard findings by execution state.

- Rebrand KOAF as SCOPE, Security Configuration & Operational Privacy Evaluation.
- Add `scope` CLI and retain `koaf` alias and internal module.
- Add Windows read-only network, DNS, host and endpoint-security collectors.
- Register stable control IDs and explicit execution state; materialize missing controls.
- Introduce shared versioned CLI and dashboard report with applicable-control coverage.
- Improve Linux structured network observations, IPv6 classification, DNS validation, Firefox profile discovery and bounded preference reading.
- Add dashboard outcome filter and control IDs, literal terminal rendering and local HTTP timeout.
- Add platform regression tests, clean-wheel installation, native Windows CI smoke and Firefox browser E2E.
- Add browser print/PDF and safer bounded Linux opt-in log opening.

## v0.1.1 — historical, integrated 2026-11-19 (release pending)

- Local browser dashboard, opt-in external lookups and logging, safer redirects and redaction.
- Modular Linux checks and Python/Chromium CI.

## v0.1.0

- Initial read-only Kali OPSEC auditing foundation.

See git history for the complete historical changes.
