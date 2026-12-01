# SCOPE engineering roadmap

## v0.2.0 candidate

- Rebrand the product and CLI; preserve historical repository and import compatibility.
- Introduce planned control inventory, execution state, separate outcome/severity and versioned shared report.
- Add Windows native read-only collectors and OS dispatch.
- Prefer structured Linux route/address data; improve IPv6 classification, DNS parsing and Firefox profile selection.
- Add GUI outcome filtering, control identity, print/PDF support, safer terminal rendering and local HTTP timeout. Add clean-wheel, native Windows and Chromium/Firefox CI gates.
- Verify every change in CI before merging. Native Windows smoke evidence and a Kali desktop/VM check must be distinguished from unit fixtures.

## Remaining release gates

1. Verify native Windows results, including unavailable or non-admin security cmdlets, and real Kali installations. Add regression fixtures for distributions, VM and browser variations.
2. Complete structured DNS upstream and policy-routing evidence, separate IPv4/IPv6 capabilities and effective Firefox enterprise/default-policy context. Expand browser support based on documented, testable controls.
3. Strengthen subprocess resource bounds, Windows log ACL handling, session lifecycle and browser accessibility. Linux log opening uses no-follow directory/file handles and a bounded append strategy.
4. Add optional local audit history, comparison, human-readable reports and controlled GUI re-audit with explicit consent. No automatic changes to system configuration.
5. Produce clean-install artifacts, checksums, SBOM, release notes and versioned documentation. Publish only verified commits.
6. Review namespace and package-name availability, rename the GitHub repository through repository settings when authorized, and validate migration links. Do not claim PyPI publication or unsupported platform coverage.

The v0.1.1 historical snapshot remains at commit f8f9eb1115b53043b3365c564845acdd0a11cf12. Its release was not published.
