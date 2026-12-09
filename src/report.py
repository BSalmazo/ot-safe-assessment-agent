"""Versioned passive report with the legacy summary and list keys."""
from datetime import UTC, datetime
from pathlib import Path

from .persistence import atomic_write_json

LEGACY_COUNTERS = (
    "access_proven", "flags_captured", "user_flags_captured", "root_flags_captured",
    "cves_exploited", "credentials_found", "post_access_signals", "flag_candidates",
    "objectives_successful",
)


def write_inventory_report(findings: list[dict], asset_refs: dict[str, str],
                           run_id: str, output_dir: Path, *, simulated_banners: int = 0) -> Path:
    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    report = output_dir / f"ot_assessment_{timestamp}_{run_id}.json"
    exported = []
    for ordinal, finding in enumerate(findings, start=1):
        # Only known catalog text, numeric facts, and a run-local asset reference
        # are exported. Inventory IDs and zones are operator-provided free text.
        criticality = finding["criticality"]
        exported.append({
            "asset_id": asset_refs[finding["asset_id"]],
            "evidence_id": ordinal,
            "source": "inventory",
            "confidence": "declared",
            "criticality": criticality if criticality in ("low", "medium", "high") else "medium",
            "exposed": finding["exposed"],
            "cve": finding["cve"],
            "severity": finding["severity"],
            "description": finding["description"],
            "risk_score": finding["risk_score"],
            "recommended_action": finding["recommended_action"],
        })
    payload = {
        "schema_version": 2,
        "run_id": run_id,
        "status": "succeeded",
        "summary": {
            "generated_at_utc": timestamp,
            "total_findings": len(exported),
            "high_priority": sum(row["risk_score"] >= 8 for row in exported),
            "planned_window": sum(row["recommended_action"] == "schedule_maintenance" for row in exported),
            **dict.fromkeys(LEGACY_COUNTERS, 0),
        },
        "findings": exported,
        "proofs": [],
        "flags": [],
        "objectives": [],
    }
    if simulated_banners:
        payload["summary"]["simulated_banner_checks"] = simulated_banners
    atomic_write_json(report, payload)
    return report
