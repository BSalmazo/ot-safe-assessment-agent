#!/usr/bin/env bash
set -euo pipefail

REPO_URL="https://github.com/BSalmazo/ot-safe-assessment-agent.git"
CACHE_DIR="$HOME/.cache/ot-safe-assessment-agent"
DEST_DIR="${1:-$PWD}"

if [ ! -d "$CACHE_DIR/.git" ]; then
  git clone "$REPO_URL" "$CACHE_DIR"
else
  git -C "$CACHE_DIR" pull origin main
fi

if command -v apt-get >/dev/null 2>&1; then
  if [ -f "$CACHE_DIR/system-packages.txt" ]; then
    sudo apt-get update
    xargs -a "$CACHE_DIR/system-packages.txt" sudo apt-get install -y
  fi
else
  echo "Aviso: apt-get nao encontrado. Instale manualmente os pacotes de system-packages.txt se necessario."
fi

rsync -av --delete \
  --exclude ".git" \
  --exclude ".venv" \
  --exclude "data/reports" \
  --exclude "data/knowledge/*.jsonl" \
  --exclude "data/targets" \
  "$CACHE_DIR/" \
  "$DEST_DIR/"

cd "$DEST_DIR"
python3 -m venv .venv
.venv/bin/python -m pip --disable-pip-version-check install -q -r requirements.txt
chmod +x ./agent.py

clear
echo "Agent atualizado."
echo "Dependencias do sistema e Python verificadas."
echo
echo "Rode agora:"
echo "./agent.py <IP_DA_MAQUINA_HTB>"
