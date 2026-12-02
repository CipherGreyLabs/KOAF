# Contributing to SCOPE

Bug fixes, tests and new read-only configuration checks are welcome.

Install the development dependencies in a virtual environment:

```bash
python -m pip --isolated install --index-url https://pypi.org/simple --require-hashes --only-binary=:all: -r packaging/dev-requirements.lock -r packaging/build-requirements.lock
python -m pip install --no-deps --no-build-isolation -e ".[dev]"
ruff check .
python -m pytest
```

Use `packaging/browser-requirements.lock` for the dashboard browser tests.
Run browser or platform tests when changing those components. Explain what
you tested in the pull request.

Use fictional fixtures and reserved IP ranges. Never include personal information, credentials, actual system reports or private paths in a commit, issue or screenshot. Redact diagnostic output before posting it.

New checks should have a stable control ID, distinguish unknown results from confirmed observations and leave system settings unchanged. External requests must be explicitly enabled by the user.
