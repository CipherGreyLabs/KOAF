# Roadmap

SCOPE is a read-only Windows and Linux assessment tool with a local browser dashboard and versioned JSON reports.

## Release candidate checks

- Review the platform-specific and parser regression tests, generated input tests and measured branch coverage.
- Check the tracked source and reachable Git history for secrets.
- Verify the release wheel matches a clean rebuild from its source archive in the same CI environment.
- Require successful Linux, Windows, Kali and browser tests and verified build provenance for the exact release commit.
- Test on a Kali desktop/VM and representative non-administrator Windows installations. Hosted runners and containers do not cover these environments.
- Review remaining filesystem race conditions and command isolation limitations. Obtain an independent security review before a stable release.
- Verify the manual publication workflow on a candidate. The Windows executable still needs Authenticode signing; cross-environment reproducibility is not established.

## Later

- Expand read-only endpoint and policy checks where reliable evidence is available.
- Add scoped control mappings and machine-readable interoperability exports.
- Rename the repository and check package name availability before distribution.

The original KOAF snapshot remains in Git history. Do not treat successful CI as a certification of system security or anonymity.
