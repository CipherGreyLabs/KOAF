# SCOPE v0.2.1 release candidate

This is the qualification checklist for the existing 0.2.1 package version.
A release candidate is an exact main commit and its tested CI artifacts, not a
new version number, a public tag or a stable release.

## Required evidence

- The main push CI run for the exact commit succeeds, including Linux Python
  3.10–3.13, Windows native tests, offline non-root Kali, Chromium and Firefox.
- The aggregate check, dependency lock validation, dependency audit, static
  checks, tracked-source and Git history scan succeed.
- The source archive rebuilds an identical wheel in the same CI environment.
- The Windows desktop executable passes no-argument graphical startup and
  duplicate-launch checks. The console client passes CLI, dashboard and strict
  exit-code smoke tests. The installer passes per-user install, shortcut launch
  and uninstall checks. The separate frozen offline worker probe passes.
- The Python and Windows artifact directories contain the expected nine
  files in total, with matching checksums.
- Build attestations are generated and independently verified for all nine
  files against the exact main source commit and CI workflow.
- The Python qualification jobs install and exercise both distributions on
  Linux and Windows. Each `scope-python-qualification-*` artifact records
  the commit, Python version, CI run and attempt, and checksums for the
  files tested.

Use the successful push run on main as the artifact source. A pull request
build or a successful run for another commit is not a substitute.

## Candidate files

| Artifact | Files |
| --- | --- |
| scope-python | Python wheel, source archive, runtime SBOM, SHA256SUMS |
| scope-windows | Desktop executable, console client, installer, build inventory, SHA256SUMS |

The checksum files are renamed for a future GitHub release so they do not
collide. Their content must remain unchanged.

## Before public preview

- Enable the `SCOPE required checks` status check for main and restrict
  bypasses. This requires repository administration.
- Review the candidate on a representative non-administrator Windows
  installation and a Kali desktop or VM. Hosted CI does not replace these
  checks.
- Review the release notes and the documented limitations in SECURITY.md.
- Use the manually triggered release workflow only after approving publication.
  The Python preview uses `release-python.yml`. It verifies the exact
  successful main build and its attestations, creates a draft, checks the
  uploaded bytes and then publishes a prerelease if publication was enabled.
  Supply the successful main CI run ID shown in its Actions URL.

For v0.2.1 publication, require trusted timestamped Authenticode on the exact
tested and attested desktop executable, console client and installer. Record
the Defender Antivirus and SmartScreen results separately on a clean Windows
standard account for both the portable download and installer. Preserve Mark
of the Web during the download test. See the [code signing
policy](CODE_SIGNING.md).

Live external lookups are opt-in and
their providers can be unavailable. Report redaction is not a DLP guarantee.
Closing a session releases retained report references; it does not guarantee
physical memory zeroization. No independent external security audit has been
completed as part of this qualification.

Do not describe a qualified candidate as a certified security product or
stable v1.0 release. No tag or release is created by the CI workflow.
