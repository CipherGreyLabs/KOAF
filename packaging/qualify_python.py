"""Verify and install the exact CI Python artifacts in clean environments."""

import json
import os
import subprocess
import sys
import tempfile
import venv
from pathlib import Path

from verify_release import VERSION, verify


def main(directory: Path, evidence: Path) -> None:
    verify(directory, "python")
    target = os.environ["GITHUB_SHA"]
    actual = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    if actual != target:
        raise ValueError("Qualification checkout differs from the CI commit")
    locks = ("build-requirements.lock", "runtime-requirements.lock")
    for kind, suffix in (("wheel", ".whl"), ("sdist", ".tar.gz")):
        with tempfile.TemporaryDirectory() as work:
            environment = Path(work) / "install"
            venv.EnvBuilder(with_pip=True).create(environment)
            scripts = environment / ("Scripts" if os.name == "nt" else "bin")
            python = scripts / ("python.exe" if os.name == "nt" else "python")
            cli = scripts / ("scope.exe" if os.name == "nt" else "scope")
            artifact, = directory.glob(f"*{suffix}")
            requirements = [arg for lock in locks for arg in ("-r", f"packaging/{lock}")]
            subprocess.run(
                [python, "-m", "pip", "--isolated", "install", "--index-url",
                 "https://pypi.org/simple", "--require-hashes", "--only-binary=:all:",
                 *requirements],
                check=True, timeout=180,
            )
            subprocess.run(
                [python, "-m", "pip", "--isolated", "install", "--no-build-isolation",
                 "--no-deps", artifact],
                check=True, timeout=180,
            )
            subprocess.run([python, "-m", "pip", "check"], check=True, timeout=30)
            subprocess.run(
                [python, "packaging/smoke_exe.py", cli], check=True, timeout=600,
            )
            print(f"{kind} installed and passed CLI and loopback dashboard checks")

    evidence.parent.mkdir(parents=True, exist_ok=True)
    evidence.write_text(json.dumps({
        "commit": target,
        "version": VERSION,
        "run_id": os.environ["GITHUB_RUN_ID"],
        "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"],
        "platform": sys.platform,
        "python": sys.version.split()[0],
        "sha256_manifest": (directory / "SHA256SUMS").read_text(encoding="ascii").splitlines(),
        "wheel": "PASS",
        "sdist": "PASS",
    }, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
