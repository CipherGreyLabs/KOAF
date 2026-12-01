# Roadmap

The current development version supports local Windows and Linux assessments, a browser dashboard and JSON output.

## Next

- Test on Kali desktop and VM installations and native Windows systems without administrator rights.
- Extend selected policy coverage where effective settings can be verified. Local policy inventories do not establish browser runtime behavior.
- Extend endpoint checks where reliable read-only configuration data is available. The first kernel and Windows platform checks are in place.
- Local re-audits, group progress and session-only comparisons are implemented.
- Expand fixtures for platform-specific errors and incomplete command output.
- Complete Windows process-tree containment, external lookup deadlines and dashboard session lifecycle. Linux process-group cleanup and fixed command paths are implemented.
- Compare saved redacted reports across sessions through explicit import; automatic persistent history is not planned by default.
- Verify standalone Windows and Python release artifacts in CI. Add independently verified build provenance, hash-pinned dependencies and code signing before a stable release.
- Rename the repository and check package name availability before distribution.

The original KOAF snapshot is retained in git history. No GitHub release or PyPI package has been published.
