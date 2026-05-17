#!/usr/bin/env bash
set -euo pipefail

CAI_DIR="${1:-$HOME/.local/share/cai-framework-env}"
PYTHON_BIN="${PYTHON_BIN:-python3}"

if command -v python3.12 >/dev/null 2>&1; then
  PYTHON_BIN="${PYTHON_BIN:-python3.12}"
fi

mkdir -p "$(dirname "$CAI_DIR")"

if [ ! -d "$CAI_DIR" ]; then
  "$PYTHON_BIN" -m venv "$CAI_DIR"
fi

"$CAI_DIR/bin/python" -m pip install --upgrade pip >/dev/null
"$CAI_DIR/bin/python" -m pip install --upgrade cai-framework >/dev/null

ENV_FILE="$CAI_DIR/.env"
if [ ! -f "$ENV_FILE" ]; then
  cat > "$ENV_FILE" <<'ENVEOF'
OPENAI_API_KEY=""
ANTHROPIC_API_KEY=""
OLLAMA=""
PROMPT_TOOLKIT_NO_CPR=1
CAI_STREAM=false
CAI_GUARDRAILS=true
ENVEOF
fi

cat <<EOFOUT
CAI instalado em: $CAI_DIR

Configure a chave no arquivo:
$ENV_FILE

Exemplo:
OPENAI_API_KEY="sua-chave"

Para abrir:
cd $CAI_DIR
source bin/activate
set -a && source .env && set +a
cai
EOFOUT
