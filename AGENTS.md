# SCOPE development instructions

SCOPE (Security Configuration & Operational Privacy Evaluation), formerly KOAF, is a read-only Windows/Linux security and privacy configuration assessment framework.

Keep all checks defensive, explainable, local-first and read-only. Do not add system changes, evasion, anti-forensics, credential collection, hidden uploads or claims of anonymity. External services require explicit --external. Minimize and redact sensitive observations; use fixed command arguments and bound external responses. Never require elevation for standard operation.

Keep stable control IDs; distinguish observed results, severity, outcome and execution state. Unknown and skipped controls must not imply safety. Do not double-count correlation notes. Preserve CLI and report compatibility deliberately and document schema changes.

Validate with compileall, Ruff, pytest, local-only CLI/JSON smoke and Chromium E2E; use native Windows and Linux test evidence when claiming platform support. Do not run external lookups automatically in CI. Update README, CHANGELOG and tests. No release without passing gates.
