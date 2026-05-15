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

echo "[1/3] Execucao segura em modo passivo (default)"
python src/agent.py --assets data/assets_example.json --policy config/policy.yaml

echo "[2/3] Tentativa de coleta ativa sem aprovacao (deve ser bloqueada por politica)"
python src/agent.py --assets data/assets_example.json --policy config/policy_simulated_active.yaml --try-active-check || true

echo "[3/3] Coleta ativa minima com aprovacao explicita (simulada)"
python src/agent.py --assets data/assets_example.json --policy config/policy_simulated_active.yaml --try-active-check --active-approved

printf "\nRelatorios gerados:\n"
ls -1 data/reports/ot_assessment_*.json

printf "\nUltimas decisoes de politica:\n"
tail -n 10 data/reports/decisions.log
