# Security

SCOPE is under development. Fixes are maintained on the main branch.

Use GitHub's private vulnerability reporting option under the repository's Security tab if it is enabled. Do not post sensitive vulnerability details in a public issue. If private reporting is unavailable, contact the repository maintainer through GitHub to arrange a private channel.

Include the affected version, a minimal reproduction, the impact and any relevant redacted logs. Do not send credentials, access tokens, machine identifiers or actual audit reports.

SCOPE runs local checks without modifying system configuration. External services are opt-in. The dashboard is intended for a single local user; it is not an authentication boundary against other processes on the same machine. HTTP connections have a 15-second deadline. Session URLs expire after 12 hours; restart SCOPE to create a new session. Expiry does not erase the in-memory report; close SCOPE when finished.

On Windows, command collectors start suspended and must enter a kill-on-close Job Object before execution. If containment cannot be established, the command is not run. This does not isolate privileges or provide a sandbox for arbitrary code.

Optional external HTTP requests run in disposable spawned processes. Each lookup has a five-second response deadline, including worker startup and network I/O; bounded cleanup can add time. Requests may still reach the selected service before a timeout. No external checks run by default.

The packaged report schema is `koaf/assets/report.schema.json`. It validates structure, not the truth of observations, completeness of redaction or accuracy of assessment results.
