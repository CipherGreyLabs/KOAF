"""Verify that a release CI run belongs to the exact protected source commit."""

import json
import re
import subprocess
import sys


def main(repository: str, commit: str, run_id: str) -> None:
    if not re.fullmatch(r"[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+", repository):
        raise ValueError("Invalid repository")
    if not re.fullmatch(r"[a-f0-9]{40}", commit) or not re.fullmatch(r"[0-9]+", run_id):
        raise ValueError("Invalid commit or CI run ID")
    run = json.loads(subprocess.check_output(
        ["gh", "api", f"repos/{repository}/actions/runs/{run_id}"], timeout=30,
    ))
    expected = {
        "id": int(run_id),
        "head_sha": commit,
        "head_branch": "main",
        "event": "push",
        "path": ".github/workflows/ci.yml",
        "status": "completed",
        "conclusion": "success",
    }
    if any(run.get(key) != value for key, value in expected.items()):
        raise ValueError("CI run must be a successful SCOPE CI push for the exact main commit")
    if (run.get("head_repository") or {}).get("full_name") != repository:
        raise ValueError("CI run must originate in the release repository")
    print("Successful exact-commit CI run verified")


if __name__ == "__main__":
    main(*sys.argv[1:])
