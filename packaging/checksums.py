"""Write SHA-256 checksums for the candidate files in a directory."""

import hashlib
import sys
from pathlib import Path

directory = Path(sys.argv[1])
output = directory / "SHA256SUMS"
lines = []
for path in sorted(directory.iterdir()):
    if path.is_file() and path != output:
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        lines.append(f"{digest.hexdigest()}  {path.name}")
output.write_text("\n".join(lines) + "\n", encoding="ascii", newline="\n")
