from __future__ import annotations

from typing import Any, Dict, List

# Example inventory catalog. Production data should come from official ICS advisory sources.
VULN_DB = {
    ("Siemens", "S7-1200", "4.4"): [
        {
            "id": "CVE-2020-15782",
            "severity": "high",
            "description": "Example mapping for legacy firmware risk",
        }
    ],
    ("Generic", "Industrial-HMI", "2.1"): [
        {
            "id": "CVE-2021-0001",
            "severity": "medium",
            "description": "Example web component issue",
        }
    ],
}


def correlate_vulns(observations: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    for obs in observations:
        key = (obs.get("vendor"), obs.get("product"), obs.get("version"))
        for v in VULN_DB.get(key, []):
            results.append(
                {
                    "asset_id": obs["asset_id"],
                    "zone": obs.get("zone"),
                    "criticality": obs.get("criticality", "medium"),
                    "exposed": obs.get("exposed", False),
                    "cve": v["id"],
                    "severity": v["severity"],
                    "description": v["description"],
                }
            )
    return results
