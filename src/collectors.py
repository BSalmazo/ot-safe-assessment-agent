from __future__ import annotations

from typing import Any, Dict, List


def passive_discovery(assets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    findings = []
    for a in assets:
        findings.append(
            {
                "asset_id": a["id"],
                "source": "inventory",
                "ip": a.get("ip"),
                "vendor": a.get("vendor"),
                "product": a.get("product"),
                "version": a.get("version"),
                "zone": a.get("zone"),
                "criticality": a.get("criticality", "medium"),
                "exposed": bool(a.get("exposed", False)),
            }
        )
    return findings


def safe_banner_check(asset: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "asset_id": asset["id"],
        "check": "safe_banner_check",
        "status": "simulated",
        "note": "MVP only: no network packet sent",
    }
