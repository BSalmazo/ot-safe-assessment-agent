from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List


def write_report(prioritized: List[Dict[str, Any]], output_dir: str = "data/reports") -> str:
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    ts = datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    path = Path(output_dir) / f"ot_assessment_{ts}.json"

    summary = {
        "generated_at_utc": ts,
        "total_findings": len(prioritized),
        "high_priority": len([x for x in prioritized if x.get("risk_score", 0) >= 8]),
        "planned_window": len([x for x in prioritized if x.get("recommended_action") == "janela_planejada"]),
    }

    payload = {"summary": summary, "findings": prioritized}
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)

    return str(path)
