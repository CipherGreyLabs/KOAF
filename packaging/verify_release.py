"""Check the exact contents and checksums of the two release directories."""

import hashlib
import re
import runpy
import sys
from pathlib import Path

VERSION = runpy.run_path(str(Path(__file__).resolve().parents[1] / "src/koaf/__init__.py"))[
    "__version__"
]

EXPECTED = {
    "python": {
        f"scope_assessment-{VERSION}-py3-none-any.whl",
        f"scope_assessment-{VERSION}.tar.gz",
        "runtime-dependencies.cdx.json",
    },
    "windows": {
        "scope-windows-x64.exe",
        "scope-cli-x64.exe",
        "SCOPE-Setup-x64.exe",
        "windows-build-inventory.json",
    },
}


def verify(directory: Path, kind: str) -> None:
    expected = EXPECTED[kind]
    entries = list(directory.iterdir())
    if {entry.name for entry in entries} != expected | {"SHA256SUMS"}:
        raise ValueError("Unexpected or missing release files")
    if any(entry.is_symlink() or not entry.is_file() for entry in entries):
        raise ValueError("Release artifacts must be regular files")
    manifest = directory / "SHA256SUMS"
    if manifest.stat().st_size > 8192:
        raise ValueError("Release manifest is too large")
    listed = {}
    for line in manifest.read_text(encoding="ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9_.-]+)", line)
        if not match:
            raise ValueError("Malformed checksum manifest")
        digest, name = match.groups()
        if name not in expected or name in listed:
            raise ValueError("Unexpected or duplicate checksum entry")
        listed[name] = digest
    if listed.keys() != expected:
        raise ValueError("Incomplete checksum manifest")
    for name, digest in listed.items():
        hasher = hashlib.sha256()
        with (directory / name).open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                hasher.update(chunk)
        if hasher.hexdigest() != digest:
            raise ValueError("Release checksum mismatch")


if __name__ == "__main__":
    if sys.argv[1:] == ["--version"]:
        print(VERSION)
    else:
        verify(Path(sys.argv[1]), sys.argv[2])
        print("Release files and checksums verified")
