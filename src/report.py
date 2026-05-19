from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional


def write_report(
    prioritized: List[Dict[str, Any]],
    proofs: Optional[List[Dict[str, Any]]] = None,
    flags: Optional[List[Dict[str, Any]]] = None,
    objectives: Optional[List[Dict[str, Any]]] = None,
    output_dir: str = "data/reports",
) -> str:
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    ts = datetime.utcnow().strftime("%Y%m%dT%H%M%S%fZ")
    path = Path(output_dir) / f"ot_assessment_{ts}.json"
    objectives_list = objectives or []

    summary = {
        "generated_at_utc": ts,
        "total_findings": len(prioritized),
        "high_priority": len([x for x in prioritized if x.get("risk_score", 0) >= 8]),
        "planned_window": len([x for x in prioritized if x.get("recommended_action") == "janela_planejada"]),
        "access_proven": len([x for x in (proofs or []) if x.get("access_proven") is True])
        + len([x for x in objectives_list if x.get("objective_type") == "access_proven" and x.get("success") is True]),
        "flags_captured": len([x for x in (flags or []) if x.get("captured") is True])
        + len([x for x in objectives_list if x.get("objective_type") == "flag_captured" and x.get("success") is True]),
        "user_flags_captured": len(
            [
                x
                for x in objectives_list
                if x.get("objective_type") == "flag_captured" and x.get("success") is True and x.get("flag_scope") == "user"
            ]
        ),
        "root_flags_captured": len(
            [
                x
                for x in objectives_list
                if x.get("objective_type") == "flag_captured" and x.get("success") is True and x.get("flag_scope") == "root"
            ]
        ),
        "cves_exploited": len(
            [x for x in objectives_list if x.get("objective_type") == "cve_exploited" and x.get("success") is True]
        ),
        "credentials_found": len(
            [x for x in objectives_list if x.get("objective_type") == "credential_found" and x.get("success") is True]
        ),
        "post_access_signals": len(
            [
                x
                for x in objectives_list
                if x.get("objective_type")
                in {
                    "post_access_enumeration",
                    "privilege_escalation_signal",
                    "jwt_claims_analyzed",
                    "jwt_weakness_signal",
                    "idor_signal",
                    "authenticated_object_access",
                    "admin_action_surface",
                }
                and x.get("success") is True
            ]
        ),
        "flag_candidates": len(
            [x for x in objectives_list if x.get("objective_type") == "flag_candidate" and x.get("success") is True]
        ),
        "objectives_successful": len([x for x in objectives_list if x.get("success") is True]),
    }

    payload = {
        "summary": summary,
        "findings": prioritized,
        "proofs": proofs or [],
        "flags": flags or [],
        "objectives": objectives or [],
    }
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)

    return str(path)
