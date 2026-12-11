#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SIM_DIR="$(mktemp -d)"
trap 'rm -rf -- "$SIM_DIR"' EXIT

assets="$ROOT_DIR/data/assets_example.json"
passive="$ROOT_DIR/config/policy.yaml"
simulated="$ROOT_DIR/config/policy_simulated_active.yaml"
agent="$ROOT_DIR/src/agent.py"

python3 "$agent" --assets "$assets" --policy "$passive" --output-dir "$SIM_DIR"

exit_code=0
python3 "$agent" --assets "$assets" --policy "$simulated" --output-dir "$SIM_DIR" \
  --try-active-check || exit_code=$?
test "$exit_code" -eq 3

python3 "$agent" --assets "$assets" --policy "$simulated" --output-dir "$SIM_DIR" \
  --try-active-check --active-approved
