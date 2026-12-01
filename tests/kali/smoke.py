"""Run in the Kali container with no network or elevated permissions."""

import json
import os
from pathlib import Path

from koaf.shell import run_cmd

assert os.geteuid() != 0
assert "ID=kali" in Path("/etc/os-release").read_text()
result = run_cmd(["/opt/scope/bin/scope", "--audit", "--json"], timeout=30)
assert result.returncode == 0, "CLI returned an error"
report = json.loads(result.stdout)
assert report["tool"] == "SCOPE"
assert report["redacted"]
controls = {item["control_id"]: item for item in report["findings"]}
assert controls["NET-001"]["outcome"] != "UNKNOWN"
assert all(controls[cid]["execution"] == "SKIPPED"
           for cid in ("EXT-001", "EXT-002", "EXT-003"))
assert controls["WIN-001"]["execution"] == "NOT_APPLICABLE"
assert controls["WIN-006"]["execution"] == "NOT_APPLICABLE"
assert controls["LNX-001"]["outcome"] in {"PASS", "REVIEW"}
assert controls["LNX-001"]["execution"] == "COMPLETED"
assert not Path("logs").exists()
print("Kali non-root offline audit passed")
