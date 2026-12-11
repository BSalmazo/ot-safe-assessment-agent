#!/usr/bin/env bash
set -euo pipefail

bundle=$(cd -- "${1:?Usage: test-install.sh BUNDLE_DIRECTORY}" && pwd -P)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export OTSAFE_DATA_DIR="$tmp/data"
export OTSAFE_BIN_DIR="$tmp/bin"
export XDG_CONFIG_HOME="$tmp/config"
export OTSAFE_PYTHON=${OTSAFE_PYTHON:-python3}
config="$XDG_CONFIG_HOME/otsafe/config.json"
baseline=${OTSAFE_UPGRADE_BASELINE:-"$bundle"}
"$baseline/install.sh" --offline "${@:2}"
command="$OTSAFE_BIN_DIR/otsafe"
"$command" config add sample-s7-1200 192.0.2.10 \
    --fixture "$baseline/examples/data/target_fixtures/s7-1200.json" --port 102
"$command" --format json sample-s7-1200 > "$tmp/result.json"
"$OTSAFE_PYTHON" - "$tmp/result.json" <<'PY'
import json
from pathlib import Path
import sys
result = json.loads(Path(sys.argv[1]).read_text())
assert result["status"] == "succeeded" and result["origin"] == "simulated"
assert result["observations"][0]["port"] == 102
PY
test -s "$config"
before=$(sha256sum "$config")
count=$(find "$XDG_CONFIG_HOME/otsafe/reports" -type f | wc -l)
report_digest=$(find "$XDG_CONFIG_HOME/otsafe/reports" -type f -exec sha256sum {} +)
test "$count" = 1
old_path=$(readlink "$command")
"$bundle/install.sh" --offline "${@:2}"
test "$old_path" != "$(readlink "$command")"
"$command" sessions list | "$OTSAFE_PYTHON" -c 'import json,sys; assert len(json.load(sys.stdin)) == 1'
case " $* " in
  *" --tui "*) "$OTSAFE_PYTHON" "$(dirname -- "${BASH_SOURCE[0]}")/test-terminal-start.py" "$command" ;;
esac
if [[ -x "$bundle/rollback.sh" ]]; then
    new_path=$(readlink "$command")
    "$bundle/rollback.sh"
    test "$(readlink "$command")" = "$old_path"
    "$command" sessions list | "$OTSAFE_PYTHON" -c 'import json,sys; assert len(json.load(sys.stdin)) == 1'
    ln -sfn "$new_path" "$command"
fi
test "$before" = "$(sha256sum "$config")"
test "$report_digest" = "$(find "$XDG_CONFIG_HOME/otsafe/reports" -type f -exec sha256sum {} +)"
test "$count" = "$(find "$XDG_CONFIG_HOME/otsafe/reports" -type f | wc -l)"
"$command" sessions list | "$OTSAFE_PYTHON" -c 'import json,sys; assert len(json.load(sys.stdin)) == 1'
fixtures="$bundle/examples/data/inventory_fixtures"
if [[ -d "$fixtures" ]]; then
    "$command" --format json 127.0.0.1 --offline \
        --inventory "synthetic:nmap=$fixtures/nmap.xml" \
        --inventory "synthetic:tshark=$fixtures/tshark.json" \
        --inventory "synthetic:zeek=$fixtures/zeek.json" \
        --inventory "synthetic:suricata=$fixtures/suricata.json" > "$tmp/inventory.json"
    "$OTSAFE_PYTHON" - "$tmp/inventory.json" <<'PYTHON'
import json
from pathlib import Path
import sys
result = json.loads(Path(sys.argv[1]).read_text())
assert result["status"] == "succeeded" and result["origin"] == "simulated"
assert result["observations"] == [] and result["device"] is None
inventory = result["identification"]["inventory"]
assert len(inventory["sources"]) == 4
assert {row["application"] for row in inventory["protocols"]} == {"http", "s7comm", "mqtt", "modbus_tcp"}
print("Installed workbench imported four recorded producers without target traffic.")
PYTHON
    cp "$fixtures/tshark.json" "$tmp/traffic.json"
    "$OTSAFE_PYTHON" - "$tmp" <<'PYTHON'
import hashlib
import json
from pathlib import Path
import sys
root = Path(sys.argv[1])
digest = hashlib.sha256((root / "traffic.json").read_bytes()).hexdigest()
(root / "operational.json").write_text(json.dumps({
    "schema_version": 1, "target": "127.0.0.1", "sources": [{
        "path": "traffic.json", "sha256": digest, "format": "tshark", "channel": "traffic_capture",
        "acquisition": "bundle-validation", "origin": "simulated", "acquired_at": "2025-12-30T00:00:00Z",
    }],
}))
PYTHON
    "$command" --format json 127.0.0.1 --offline --evidence-bundle "$tmp/operational.json" > "$tmp/operational-result.json"
    "$OTSAFE_PYTHON" - "$tmp/operational-result.json" <<'PYTHON'
import json
from pathlib import Path
import sys
result = json.loads(Path(sys.argv[1]).read_text())
assert result["status"] == "succeeded" and result["origin"] == "simulated"
operational = result["identification"]["operational"]
assert not operational["protocols"] and len(operational["simulated_protocols"]) == 4
assert result["observations"] == [] and result["confirmed_findings"] == []
print("Installed workbench verified an acquisition manifest and separated simulated evidence.")
PYTHON
    "$command" --format json 127.0.0.1 --offline --evidence "$fixtures/tshark.json" \
        --evidence "$fixtures/tshark.json" --evidence-simulated > "$tmp/direct-evidence-result.json"
    "$OTSAFE_PYTHON" - "$tmp/direct-evidence-result.json" <<'PYTHON'
import json
from pathlib import Path
import sys
result = json.loads(Path(sys.argv[1]).read_text())
assert result["status"] == "succeeded" and result["observations"] == []
operational = result["identification"]["operational"]
assert operational["duplicate_files_skipped"] == 1
assert len(operational["simulated_protocols"]) == 4 and len(operational["sources"]) == 1
assert operational["sources"][0]["association"] == "address_matched"
print("Installed workbench recognized selected files without a manifest.")
PYTHON
fi
if [[ ${OTSAFE_VALIDATE_IP_FIRST:-0} == 1 ]]; then
    installed_python="$(dirname "$(readlink -f "$command")")/python"
    "$installed_python" "$(dirname -- "${BASH_SOURCE[0]}")/validate-ip-first.py" "$command"
    "$installed_python" "$(dirname -- "${BASH_SOURCE[0]}")/test-terminal-start.py" "$command" --navigation
fi
"$bundle/uninstall.sh"
test ! -e "$command"
test -s "$config"
test -s "$XDG_CONFIG_HOME/otsafe/sessions.sqlite3"
printf 'Offline installation, upgrade and removal verified.\n'
