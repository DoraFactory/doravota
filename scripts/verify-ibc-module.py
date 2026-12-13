"""Require the reviewed, unmodified upstream IBC-Go module in the candidate."""
import json
import subprocess

module = "github.com/cosmos/ibc-go/v11"
expected_sum = "h1:76tAyH2N+58Wu3B1h5sCErMHF1aOQ+hfvT1iXtRFUz0="
info = json.loads(subprocess.check_output(["go", "list", "-mod=readonly", "-m", "-json", module]))
if info.get("Replace") or info.get("Version") != "v11.3.0" or info.get("Sum") != expected_sum:
    raise SystemExit(f"unexpected IBC-Go dependency: {info}")
print(f"Verified {module} {info['Version']} {info['Sum']}")
