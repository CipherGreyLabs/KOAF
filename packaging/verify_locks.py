"""Reject incomplete or inconsistent release wheel locks."""

import re

from lock_candidates import FILES, ROOT, requirements

_LINE = re.compile(r"([a-zA-Z0-9_-]+)==([a-zA-Z0-9_.+-]+)((?: --hash=sha256:[a-f0-9]{64})+)")


def main():
    shared = {}
    for filename in FILES:
        path = ROOT / filename.replace(".txt", ".lock")
        logical = path.read_text(encoding="utf-8").replace("\\\n", " ")
        pins = set()
        for raw in logical.splitlines():
            if not raw.strip() or raw.lstrip().startswith("#"):
                continue
            match = _LINE.fullmatch(" ".join(raw.split()))
            if not match:
                raise ValueError(f"Invalid lock line in {path.name}")
            pin = (match[1], match[2])
            if pin in pins:
                raise ValueError(f"Duplicate dependency in {path.name}")
            pins.add(pin)
            digests = frozenset(match[3].strip().split())
            if pin in shared and shared[pin] != digests:
                raise ValueError(f"Inconsistent hashes in {path.name}")
            shared[pin] = digests
        if pins != requirements(filename):
            raise ValueError(f"Version pins do not match {path.name}")
        print(f"{path.name}: {len(pins)} locked dependencies")


if __name__ == "__main__":
    main()
