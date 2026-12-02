"""Exercise the packaged Windows CLI and dashboard without opening a browser."""

import json
import os
import queue
import re
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from urllib.request import ProxyHandler, build_opener

from verify_release import VERSION

exe = str(Path(sys.argv[1]).resolve())
if "--windows-binary" in sys.argv:
    import pefile

    assert pefile.PE(exe).OPTIONAL_HEADER.Subsystem == 3, "CLI needs a console subsystem"
report = subprocess.run(
    [exe, "--audit", "--json"], capture_output=True, timeout=180, check=True,
)
data = json.loads(report.stdout)
assert data["tool"] == "SCOPE" and data["redacted"]
assert data["schema_version"] == "1.0"
assert all(f["execution"] == "SKIPPED" for f in data["findings"]
           if f["control_id"].startswith("EXT-"))

# Check the actual release binary, not a mocked CLI, in an empty working directory.
with tempfile.TemporaryDirectory() as work:
    version = subprocess.run([exe, "--version"], capture_output=True, timeout=30, check=True)
    assert version.stdout.strip() == VERSION.encode("ascii")
    strict = subprocess.run(
        [exe, "--audit", "--json", "--strict"],
        capture_output=True, timeout=180, cwd=work,
    )
    report = json.loads(strict.stdout)
    controls = [row for row in report["findings"] if row["control_id"]]
    ids = {row["control_id"] for row in controls}
    expected = {
        f"{prefix}-{index:03d}"
        for prefix, total in (("NET", 3), ("DNS", 4), ("EXT", 3), ("HST", 2),
                              ("BRW", 12), ("LNX", 5), ("WIN", 6))
        for index in range(1, total + 1)
    }
    assert ids == expected and len(controls) == len(ids)
    assert all(
        row["outcome"] == "UNKNOWN"
        for row in controls if not row["selected"] or row["execution"] != "COMPLETED"
    )
    assert report["redacted"] is True
    assert report["scope"]["external_enabled"] is False
    other_platform = "LNX-" if os.name == "nt" else "WIN-"
    assert all(row["execution"] == "NOT_APPLICABLE" for row in controls
               if row["control_id"].startswith(other_platform))
    chosen = [row for row in controls if row["selected"]
              and row["execution"] != "NOT_APPLICABLE"]
    if any(row["outcome"] in {"REVIEW", "FAIL"} for row in chosen):
        expected_exit = 4
    elif (not any(row["outcome"] == "PASS" for row in chosen)
          or any(row["outcome"] == "UNKNOWN" or row["execution"] != "COMPLETED"
                 for row in chosen)):
        expected_exit = 3
    else:
        expected_exit = 0
    assert strict.returncode == expected_exit
    assert not list(Path(work).iterdir()), "Default audit wrote files"
    invalid = subprocess.run([exe, "--gui", "--strict"], capture_output=True, timeout=30)
    assert invalid.returncode == 2
    print("Packaged strict CLI, 35 control IDs and no default output files passed")

process = subprocess.Popen(
    [exe, "--gui", "--redact", "--no-browser"],
    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
)
lines = queue.Queue()


def read_lines():
    for line in process.stdout:
        lines.put(line)


threading.Thread(target=read_lines, daemon=True).start()
try:
    line = lines.get(timeout=180)
    match = re.fullmatch(
        r"SCOPE dashboard \(local-only\): (http://127\.0\.0\.1:\d+/[\w-]+/)\s*", line,
    )
    assert match, "No local dashboard URL"
    url = match.group(1)
    opener = build_opener(ProxyHandler({}))
    for resource, marker in (
        ("", b"SCOPE"), ("assets/app.js", b"loadReport"), ("assets/app.css", b".sidebar"),
        ("api/report?redact=0", b'"redacted": true'),
    ):
        with opener.open(url + resource, timeout=10) as response:
            assert response.status == 200 and marker in response.read(8_000_000)
    print("Packaged Windows CLI and dashboard passed")
finally:
    if process.poll() is None:
        if os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
        else:
            process.terminate()
    process.wait(timeout=15)
