"""Reuse attributable historical evidence without reusing authorization or freshness."""
from datetime import UTC, datetime

from .operational_evidence import CLOCK_SKEW, FRESH_FOR


def _dated(value):
    if not value:
        return None
    try:
        stamp = datetime.fromisoformat(value)
        return stamp if stamp.tzinfo else None
    except (ValueError, TypeError):
        return None


def reviewed_projection(result, session, recorded_at, *, now=None):
    """Project an original saved result. The caller verifies the exact target binding."""
    now = now or datetime.now(UTC)
    original = result.get("identification") or {}
    identification = {"capture": None, "diagnostic_export": None, "remote_identity": "unsupported",
                      "reused_from": {"session": session, "recorded_at": recorded_at}}
    inventory = original.get("inventory") or {}
    allowed = {row["reference"]: row["format"] for row in inventory.get("sources", ())
               if row.get("origin") not in {"simulated", "local"} and row.get("matched_target")}
    if allowed:
        endpoints = [{**row, "references": {ref: count for ref, count in row["references"].items() if ref in allowed}}
                     for row in inventory["endpoints"] if allowed.keys() & row["references"].keys()]
        identification["inventory"] = {
            "sources": [row for row in inventory["sources"] if row["reference"] in allowed],
            "protocols": [{**row, "references": sorted(refs), "formats": sorted({allowed[ref] for ref in refs})}
                          for row in inventory.get("protocols", ()) if (refs := allowed.keys() & row["references"])],
            "endpoints": endpoints,
        }
    capture = original.get("capture") or {}
    if capture.get("origin") == "imported":
        identification["capture"] = capture
    operational = original.get("operational") or {}
    sources = [row for row in operational.get("sources", ())
               if row.get("origin") != "simulated" and row.get("matched_target", True)]
    if sources:
        refs = {row["reference"] for row in sources}
        refreshed = []
        for source in sources:
            stamp = _dated(source.get("last_observed") or source.get("acquired_at"))
            historical = not stamp or not -CLOCK_SKEW <= now - stamp <= FRESH_FOR or source.get("freshness") in {"stale", "undated"}
            refreshed.append({**source, "freshness": "historical" if historical else source["freshness"]})
        recent = {row["reference"]: row["acquisition"] for row in refreshed if row["freshness"] == "recent"}
        protocols = []
        for row in operational.get("protocols", ()):
            covered = refs.intersection(row["references"])
            if covered:
                protocols.append({**row, "references": sorted(covered),
                                  "formats": sorted({source["format"] for source in refreshed if source["reference"] in covered}),
                                  "recent_operational_acquisitions": len({recent[ref] for ref in covered if ref in recent})})
        identification["operational"] = {
            "sources": refreshed, "protocols": protocols, "captures": [row for row in operational.get("captures", ())
                                                                    if row["reference"] in refs and row["origin"] != "simulated"],
            "envelopes": {name: {ref: count for ref, count in rows.items() if ref in refs}
                          for name, rows in operational.get("envelopes", {}).items() if refs.intersection(rows)},
            "cve_records": [], "stored_advisories": [
                {"identifier": row["identifier"], "reference": row["official_reference"], "disposition": row["disposition"]}
                for row in operational.get("cve_records", ())
            ],
        }
    industrial = None
    fields = {}
    for field, info in (result.get("industrial") or {}).get("fields", {}).items():
        observations = []
        for row in info.get("observations", ()):
            if row.get("source") == "simulated" or row.get("origin") == "simulated":
                continue
            stamp = _dated(row.get("observed_at"))
            fresh = stamp and -CLOCK_SKEW <= now - stamp <= FRESH_FOR and row.get("freshness") not in {"stale", "undated"}
            observations.append({**row, "freshness": "recent" if fresh else "historical"})
        values = {row["value"] for row in observations}
        fields[field] = {
            "value": next(iter(values)) if len(values) == 1 else None,
            "status": "recorded" if len(values) == 1 else "conflicting" if values else "unknown",
            "quality": ("conflicting" if len(values) > 1 else
                        "reused" if any(row["freshness"] == "recent" for row in observations) else
                        "historical" if values else "unknown"),
            "observations": observations,
        }
    if any(item["observations"] for item in fields.values()):
        industrial = {"fields": fields, "advisory_candidates": [], "stored_advisories": [
            {"identifier": row["identifier"], "reference": row["source"], "disposition": row["applicability"]}
            for row in result["industrial"].get("advisory_candidates", ())
        ]}
        # An unchanged recent identity can carry forward the documented comparison.
        # Source records from older releases lack the fields needed for that decision.
        if "operational" in identification:
            previous_fields = result["industrial"]["fields"]
            identification["operational"]["cve_records"] = [
                {**row, "comparison_origin": "saved_record"}
                for row in operational.get("cve_records", ())
                if row["disposition"] in {"potentially_applicable", "excluded_version"}
                and row.get("matching_fields")
                and all(fields.get(field, {}).get("value") == previous_fields.get(field, {}).get("value")
                        and any(item["freshness"] == "recent" for item in fields.get(field, {}).get("observations", ()))
                        for field in row["matching_fields"])
            ]
    if not industrial and not any(identification.get(key) for key in ("inventory", "operational", "capture")):
        return None
    return identification, industrial
