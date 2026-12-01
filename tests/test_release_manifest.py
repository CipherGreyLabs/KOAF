import hashlib
import importlib.util
from pathlib import Path

import pytest

_SPEC = importlib.util.spec_from_file_location(
    "verify_release", Path(__file__).parents[1] / "packaging/verify_release.py",
)
assert _SPEC is not None and _SPEC.loader is not None
verify_release = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(verify_release)


def make_artifacts(directory):
    rows = []
    for name in sorted(verify_release.EXPECTED["windows"]):
        data = name.encode("ascii")
        (directory / name).write_bytes(data)
        rows.append(f"{hashlib.sha256(data).hexdigest()}  {name}")
    (directory / "SHA256SUMS").write_text("\n".join(rows) + "\n", encoding="ascii")


def test_complete_manifest(tmp_path):
    make_artifacts(tmp_path)
    verify_release.verify(tmp_path, "windows")


@pytest.mark.parametrize("change", ["extra", "modified", "duplicate", "missing", "traversal"])
def test_invalid_manifest_is_rejected(tmp_path, change):
    make_artifacts(tmp_path)
    manifest = tmp_path / "SHA256SUMS"
    if change == "extra":
        (tmp_path / "extra.bin").touch()
    elif change == "modified":
        (tmp_path / "scope-windows-x64.exe").write_bytes(b"changed")
    elif change == "duplicate":
        text = manifest.read_text(encoding="ascii")
        manifest.write_text(text + text, encoding="ascii")
    elif change == "missing":
        (tmp_path / "scope-windows-x64.exe").unlink()
    else:
        text = manifest.read_text(encoding="ascii")
        manifest.write_text(text.replace("scope-windows-x64.exe", "../outside"), encoding="ascii")
    with pytest.raises(ValueError):
        verify_release.verify(tmp_path, "windows")
