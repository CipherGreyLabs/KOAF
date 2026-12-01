"""Exercise the packaged Windows CLI and dashboard without opening a browser."""

import json
import queue
import re
import subprocess
import sys
import threading
from urllib.request import ProxyHandler, build_opener

exe = sys.argv[1]
report = subprocess.run(
    [exe, "--audit", "--json"], capture_output=True, timeout=180, check=True,
)
data = json.loads(report.stdout)
assert data["tool"] == "SCOPE" and data["redacted"]
assert any(f["control_id"] == "WIN-004" for f in data["findings"])
assert all(f["execution"] == "SKIPPED" for f in data["findings"]
           if f["control_id"].startswith("EXT-"))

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
        subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
    process.wait(timeout=15)
