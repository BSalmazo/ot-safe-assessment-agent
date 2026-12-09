from __future__ import annotations

from typing import Any, Dict, List

SEV_SCORE = {"low": 2, "medium": 5, "high": 8, "critical": 10}
CRT_SCORE = {"low": 2, "medium": 5, "high": 8}


def ot_risk_score(item: Dict[str, Any]) -> int:
    sev = SEV_SCORE.get(item.get("severity", "medium"), 5)
    crt = CRT_SCORE.get(item.get("criticality", "medium"), 5)
    exp = 2 if item.get("exposed", False) else 0
    return min(10, round((sev * 0.5) + (crt * 0.4) + exp))


def prioritize(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    enriched = []
    for f in findings:
        score = ot_risk_score(f)
        action = "remediate_now" if score >= 8 else "schedule_maintenance" if score >= 5 else "accept_risk"
        row = dict(f)
        row["risk_score"] = score
        row["recommended_action"] = action
        enriched.append(row)
    return sorted(enriched, key=lambda x: x["risk_score"], reverse=True)
