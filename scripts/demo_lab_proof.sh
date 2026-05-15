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

echo "[1/2] Tentativa de prova sem aprovacao explicita (deve bloquear)"
python src/agent.py \
  --assets data/assets_lab.json \
  --policy config/policy_lab_proof.yaml \
  --run-proof || true

echo "[2/2] Prova controlada com aprovacao explicita"
REPORT_PATH="$(python src/agent.py \
  --assets data/assets_lab.json \
  --policy config/policy_lab_proof.yaml \
  --run-proof \
  --active-approved)"

echo
echo "Relatorio: $REPORT_PATH"
echo
echo "Resumo da prova:"
python -m json.tool "$REPORT_PATH"
echo
echo "Decisoes de politica:"
tail -n 10 data/reports/decisions.log
