# Roadmap

The current development version supports local Windows and Linux assessments, a browser dashboard and JSON output.

## Next

- Test on Kali desktop and VM installations and native Windows systems without administrator rights.
- Improve resolver and browser policy observations without claiming live traffic or runtime policy verification.
- Extend endpoint checks where reliable read-only configuration data is available. The first kernel and Windows platform checks are in place.
- Local re-audits, group progress and session-only comparisons are implemented.
- Expand fixtures for platform-specific errors and incomplete command output.
- Review process-tree cleanup and dashboard session handling. The command helper now limits captured output; Windows creates private log files.
- Consider opt-in persistent report history and comparison across sessions.
- Build release artifacts, checksums and an SBOM. Publish only tested versions.
- Rename the repository and check package name availability before distribution.

The original KOAF snapshot is retained in git history. No GitHub release or PyPI package has been published.
