# Contributing to SCOPE

Bug fixes, tests and new read-only configuration checks are welcome.

Install the development dependencies in a virtual environment:

```bash
python -m pip install -e ".[dev]"
ruff check .
python -m pytest
```

Run browser or platform tests when changing those components. Keep changes focused and explain what was tested in the pull request.

Use fictional fixtures and reserved IP ranges. Never include personal information, credentials, actual system reports or private paths in a commit, issue or screenshot. Redact diagnostic output before posting it.

New checks should have a stable control ID, distinguish unknown results from confirmed observations and leave system settings unchanged. External requests must be explicitly enabled by the user.
