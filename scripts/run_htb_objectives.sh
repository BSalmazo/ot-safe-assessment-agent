#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  echo "Usage: $0 <target_ip> [base_url]" >&2
  echo "Example: $0 10.10.11.123 http://10.10.11.123" >&2
  exit 2
fi

TARGET_IP="$1"
BASE_URL="${2:-http://$TARGET_IP}"
RUNTIME_ASSETS="data/assets_htb_runtime.json"

if [ ! -d ".venv" ]; then
  python3 -m venv .venv
fi

source .venv/bin/activate
pip install -q -r requirements.txt

python - "$TARGET_IP" "$BASE_URL" "$RUNTIME_ASSETS" <<'PY'
import json
import sys

target_ip, base_url, output_path = sys.argv[1:4]
asset = [
    {
        "id": "htb-target",
        "ip": target_ip,
        "vendor": "HackTheBox",
        "product": "CTF Machine",
        "version": "unknown",
        "zone": "htb-vpn",
        "criticality": "high",
        "exposed": True,
        "base_url": base_url,
        "flag_pattern": r"(HTB\{[^}]+\}|FLAG\{[^}]+\}|[a-fA-F0-9]{32})",
        "flag_paths": ["/flag", "/flag.txt", "/user.txt", "/root.txt", "/static/flag.txt"],
    }
]

with open(output_path, "w", encoding="utf-8") as f:
    json.dump(asset, f, indent=2)
PY

python src/agent.py \
  --assets "$RUNTIME_ASSETS" \
  --policy config/policy_htb.yaml \
  --run-objectives
