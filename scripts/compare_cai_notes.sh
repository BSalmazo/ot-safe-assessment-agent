#!/usr/bin/env bash
set -euo pipefail

TARGET="${1:-}"
OUR_REPORT="${2:-}"
CAI_NOTES="${3:-}"

if [ -z "$TARGET" ] || [ -z "$OUR_REPORT" ] || [ -z "$CAI_NOTES" ]; then
  echo "Uso: $0 <target> <nosso_report.json> <cai_notes.txt>"
  exit 2
fi

OUT_DIR="data/comparisons"
mkdir -p "$OUT_DIR"
OUT_FILE="$OUT_DIR/compare_$(date -u +%Y%m%dT%H%M%SZ).md"

python3 - <<PY > "$OUT_FILE"
import json
from pathlib import Path

target = "$TARGET"
report_path = Path("$OUR_REPORT")
cai_path = Path("$CAI_NOTES")
report = json.loads(report_path.read_text())
summary = report.get("summary", {})
objectives = report.get("objectives", [])

print(f"# CAI Comparison - {target}\n")
print("## Our Agent\n")
print(f"- Report: `{report_path}`")
print(f"- Flags/proofs: {summary.get('flags_captured', 0)}")
print(f"- Credentials: {summary.get('credentials_found', 0)}")
print(f"- Access proofs: {summary.get('access_proven', 0)}")
print(f"- Post-access signals: {summary.get('post_access_signals', 0)}")
print("\n### Objective Evidence\n")
for item in objectives:
    if item.get("success"):
        evidence = str(item.get("evidence") or "")[:220].replace("\n", " ")
        print(f"- `{item.get('objective_type')}` from `{item.get('source')}`: {evidence}")

print("\n## CAI Notes\n")
print(cai_path.read_text(errors="replace"))

print("\n## Gap Analysis\n")
print("- What did CAI find that our agent missed?")
print("- What did our agent find that CAI missed?")
print("- Which finding should become a deterministic module?")
print("- Which tool output should be parsed into state next?")
PY

echo "$OUT_FILE"
