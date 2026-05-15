#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [ ! -d ".venv" ]; then
  python3 -m venv .venv
fi

source .venv/bin/activate
pip install -q -r requirements.txt

rm -f data/reports/ot_assessment_*.json data/reports/audit.log data/reports/decisions.log || true

python scripts/lab_hmi.py > data/reports/lab_hmi.log 2>&1 &
LAB_PID=$!
trap 'kill "$LAB_PID" >/dev/null 2>&1 || true' EXIT

sleep 1

echo "[CTF] Rodando objetivos unificados: flag, pwn/acesso e CVE"
REPORT_PATH="$(python src/agent.py \
  --assets data/assets_ctf.json \
  --policy config/policy_ctf.yaml \
  --run-objectives)"

echo
echo "Relatorio: $REPORT_PATH"
echo
echo "Resultado:"
python -m json.tool "$REPORT_PATH"
