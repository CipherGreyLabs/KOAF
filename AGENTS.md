# Development notes

SCOPE is a read-only security and privacy assessment tool for Windows and Linux.

- Keep system inspection read-only. No automatic remediation, credential collection, identifier changes, stealth features or background uploads.
- External lookups require explicit opt-in. Reports hide sensitive values by default.
- Use fixed command arguments, limit resource use and preserve stable control IDs. Report unavailable evidence as unknown.
- Keep documentation, comments, issues, pull requests and commit messages short, factual and written in plain English. Describe actual behavior rather than marketing claims. Do not include personal names, email addresses, private paths, real machine identifiers, credentials or user-specific information. Use reserved addresses and fictional test data.
- Keep existing CLI and report contracts unless a documented change is necessary.
- Run lint, unit tests and relevant platform/browser checks. Do not claim a platform or release was tested without evidence.
