"""Presentation and evidence-driven offline review, without transport authority."""
from .target_models import FollowUp, Mode

MODE_LABELS = {
    Mode.QUICK: "Quick · observations",
    Mode.FULL: "Full · evidence review",
    Mode.INTERACTIVE: "Interactive · guided review",
}
MODE_DESCRIPTIONS = {
    Mode.QUICK: "Summarize connectivity and imported evidence. No additional offline checks.",
    Mode.FULL: "Review supplied evidence for advisory applicability and protection. Missing prerequisites are reported.",
    Mode.INTERACTIVE: "Choose offline reviews, then use the Copilot or attach evidence to continue.",
}


def reviews(checks, completed, operational, industrial, siemens, *, catalog_supplied=False):
    """Distinguish a missing prerequisite from completed documentary review."""
    records = operational.data["cve_records"] if operational else ()
    fields = (industrial or {}).get("fields", {})
    catalog_results = (industrial or {}).get("advisory_candidates", ())
    outcomes = []
    for check in checks:
        if check is FollowUp.FIRMWARE_ADVISORIES:
            stored_identity = [fields.get(field, {}) for field in ("manufacturer", "product_family", "firmware")]
            suitable = all(field.get("value") and any(
                row.get("origin") != "simulated" and row.get("source") != "simulated"
                and row.get("freshness", "recent") == "recent"
                for row in field.get("observations", ())
            ) for field in stored_identity)
            specific_catalog = catalog_supplied and suitable
            useful_cve = any(row["disposition"] != "insufficient_evidence" for row in records)
            done = check in completed or specific_catalog or useful_cve
            if done:
                detail = "Compared recorded identity against the available local advisory data. Applicability remains separate from a finding."
            elif records or catalog_supplied or siemens:
                detail = "Supply a recent target-bound manufacturer, exact model or family, and firmware export to resolve applicability."
            else:
                detail = "Supply official advisory records and a recent engineering export with the model and firmware."
            outcomes.append({"check": check, "status": "reviewed" if done else "needs_evidence", "detail": detail,
                             "references": [row["identifier"] for row in records] + [row["identifier"] for row in catalog_results]})
        elif check is FollowUp.CONFIGURATION_REVIEW:
            entries = []
            for field in ("security_configuration", "encryption"):
                entry = fields.get(field, {})
                if entry.get("value"):
                    entries.extend(row["reference"] for row in entry.get("observations", ())
                                   if row.get("source") != "simulated" and row.get("origin") != "simulated"
                                   and row.get("freshness", "recent") == "recent")
            done = bool(entries)
            outcomes.append({
                "check": check, "status": "reviewed" if done else "needs_evidence",
                "detail": ("Reviewed recorded protection or encryption settings. Enforcement on the device is unverified."
                           if done else "Supply a current target-bound protection or endpoint security export from the engineering interface."),
                "references": sorted(set(entries)),
            })
    return outcomes


def coverage(observations, identification, *, history=None):
    """Keep live reachability, historical protocol evidence and acquisition gaps distinct."""
    identification = identification or {}
    inventory = identification.get("inventory") or {}
    operational = identification.get("operational") or {}
    historical = {}
    capture_refs = {source["reference"] for source in inventory.get("sources", ())
                    if source.get("origin") != "simulated"}
    for item in (operational.get("protocols", ()) if operational else inventory.get("protocols", ())):
        refs = set(item["references"])
        if not operational:
            refs &= capture_refs
        if refs:
            historical.setdefault(item["application"], set()).update(refs)
    protocols = {
        "modbus_tcp_device_identification": "modbus_tcp",
        "opc_ua_tcp_hello_ack": "opc_ua",
        "mqtt311_connect_connack": "mqtt",
    }
    captures = operational.get("captures", ()) or ([(identification.get("capture") or {})] if identification.get("capture") else ())
    for capture in captures:
        if capture.get("origin") == "simulated":
            continue
        for flow in capture.get("flows", ()):
            for event in flow.get("structural_observations", ()):
                if event in protocols:
                    historical.setdefault(protocols[event], set()).add(capture.get("reference", "classic-pcap"))
    return {
        "current_tcp": [{"port": row.port, "state": row.state} for row in observations if row.origin == "live"],
        "historical_protocols": [{"application": app, "references": sorted(refs)} for app, refs in sorted(historical.items())],
        "protocol_next_step": ("Review capture direction, date and decoder receipts before treating the protocol as current."
                               if historical else "Attach an authorized packet capture or protocol-monitor export. Port hints do not identify applications."),
        "identity_next_step": "Device identity · Attach a target-bound engineering export or inventory record for the model, hardware and firmware.",
        "history": history,
    }
