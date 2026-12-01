"""Produce reviewable hash-lock candidates from official PyPI wheel metadata."""

import json
import re
from pathlib import Path
from urllib.request import urlopen  # nosec B310 - fixed HTTPS origin below

ROOT = Path(__file__).resolve().parent
OUTPUT = ROOT.parent / "artifacts" / "locks"
PIN = re.compile(r"([a-zA-Z0-9_-]+)==([a-zA-Z0-9_.+-]+)")
FILES = ("runtime-requirements.txt", "build-requirements.txt", "windows-requirements.txt")


def requirements(name: str) -> set[tuple[str, str]]:
    if name not in FILES:
        raise ValueError("Unexpected requirements filename")
    result = set()
    for raw in (ROOT / name).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("-r "):
            result.update(requirements(line[3:]))
            continue
        match = PIN.fullmatch(line)
        if not match:
            raise ValueError("Expected an exact version pin")
        result.add((match[1], match[2]))
    return result


def hashes(name: str, version: str) -> list[str]:
    url = f"https://pypi.org/pypi/{name}/{version}/json"
    with urlopen(url, timeout=15) as response:  # nosec B310
        if response.geturl() != url:
            raise ValueError("Unexpected PyPI metadata redirect")
        payload = response.read(8_000_001)
    if len(payload) > 8_000_000:
        raise ValueError("PyPI metadata exceeds size limit")
    metadata = json.loads(payload)
    if metadata["info"]["version"] != version:
        raise ValueError("Unexpected package version")
    values = sorted({
        item["digests"]["sha256"] for item in metadata["urls"]
        if item["filename"].endswith(".whl") and not item["yanked"]
    })
    if not values or any(not re.fullmatch(r"[a-f0-9]{64}", item) for item in values):
        raise ValueError("No valid wheel hashes")
    return values


def main():
    OUTPUT.mkdir(parents=True, exist_ok=True)
    cache = {}
    for filename in FILES:
        lines = ["# Candidate only; review hashes before committing a release lock."]
        for name, version in sorted(requirements(filename)):
            key = name, version
            if key not in cache:
                cache[key] = hashes(name, version)
            flags = " ".join("--hash=sha256:" + digest for digest in cache[key])
            lines.append(f"{name}=={version} {flags}")
        result = "\n".join(lines) + "\n"
        (OUTPUT / filename).write_text(result, encoding="utf-8")
        print(filename)
        print(result)


if __name__ == "__main__":
    main()
