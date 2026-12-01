# Security

SCOPE is under development. Fixes are maintained on the main branch.

Use GitHub's private vulnerability reporting option under the repository's Security tab if it is enabled. Do not post sensitive vulnerability details in a public issue. If private reporting is unavailable, contact the repository maintainer through GitHub to arrange a private channel.

Include the affected version, a minimal reproduction, the impact and any relevant redacted logs. Do not send credentials, access tokens, machine identifiers or actual audit reports.

SCOPE runs local checks without modifying system configuration. External services are opt-in. The dashboard is intended for a single local user; it is not an authentication boundary against other processes on the same machine. HTTP connections have a 15-second deadline. Session URLs expire after 12 hours; restart SCOPE to create a new session. Expiry does not erase the in-memory report; close SCOPE when finished.

On Windows, command collectors start suspended and must enter a kill-on-close Job Object before execution. If containment cannot be established, the command is not run. This does not isolate privileges or provide a sandbox for arbitrary code.

Optional external HTTP requests run in disposable spawned processes. Each lookup has a five-second response deadline, including worker startup and network I/O; bounded cleanup can add time. Requests may still reach the selected service before a timeout. No external checks run by default.

The packaged report schema is `koaf/assets/report.schema.json`. It validates structure, not the truth of observations, completeness of redaction or accuracy of assessment results.

CI scans the tracked source snapshot and the history reachable from fetched refs using a checksum-pinned scanner. Findings are redacted; detailed scanner output is kept out of public CI logs. This does not cover deleted refs, other repositories or every kind of personal information.

After all tests and artifact checks succeed on main, CI generates build provenance for the distribution files. Publishing requires attestations that match the repository, CI workflow, main ref and exact source commit. The wheel is also rebuilt from its source archive in the same CI environment and compared byte for byte. This does not constitute Authenticode signing or a cross-environment reproducibility guarantee.

Collector data rules: raw addresses, hostnames, file paths and provider metadata belong in sensitive status or evidence fields. Titles and details must be generic descriptions; the redactor does not inspect arbitrary prose for secrets. Do not collect credentials, browser history or stable machine identifiers.

Linux browser file reads walk directory descriptors without following symbolic links. Windows reads reject reparse points on opened handles and hold directory handles during inspection. These checks reduce path substitution risks; they do not isolate against privileged actors, filesystem drivers or all same-user races. Windows collectors resolve system paths through Windows APIs and restrict the PowerShell environment and module directory. Unavailable data remains unknown.

CI exposes the aggregate `SCOPE required checks` job. Repository administrators must enable it as a required status check and restrict bypasses; the workflow cannot enforce branch protection by itself. Coverage floors are 65% on Linux and 72% on Windows (combined statement and branch coverage). These are regression floors, not security ratings. Release builds require checked-in wheel hashes from official PyPI version metadata, and the dependency audit verifies the locks cover all declared pins. The build jobs use separate clean environments; the dependency scanner runs in its own job. Hash updates require review and do not establish that the original upstream package was safe. Kali CI pins the base image digest; apt repositories can still change.


Dashboard expiry and server shutdown drop retained report references, history and runner references. Results from in-flight audits cannot repopulate a closed session. This is reference cleanup, not guaranteed memory zeroization or cancellation of already-running collectors. The browser and previously exported reports may still retain data. Redaction additionally protects known identifier-bearing control fields and diagnostic status/evidence even when a collector misses a sensitivity flag. Free-form fields still require collector review; this is not a general-purpose data loss prevention system.
