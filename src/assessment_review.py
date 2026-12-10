"""Presentation and evidence-driven offline review, without transport authority."""
from .inventory_import import inventory_class
from .service_analysis import analyze_services
from .target_models import FollowUp, Mode

MODE_LABELS = {
    Mode.QUICK: "Quick Assessment",
    Mode.FULL: "Full Assessment",
    Mode.PASSIVE: "Passive Assessment",
    Mode.LAB: "CTF / Isolated Lab",
    Mode.INTERACTIVE: "Interactive · guided review",
}
MODE_DESCRIPTIONS = {
    Mode.QUICK: "Summarize available observations or one explicitly approved TCP connection.",
    Mode.FULL: "Review advisory applicability and protection using supplied or eligible saved evidence.",
    Mode.INTERACTIVE: "Explore findings with Copilot or attached evidence. Offline reviews are optional.",
    Mode.PASSIVE: "Collect visible traffic and analyze approved local evidence without target connections.",
    Mode.LAB: "Review isolated loopback traffic and local evidence. Automated active discovery is unavailable.",
}
MANAGEMENT_CANDIDATES = {"ssh", "telnet", "rdp", "ms-wbt-server", "snmp"}


def reviews(checks, completed, records, industrial, siemens, *, catalog_supplied=False):
    """Distinguish a missing prerequisite from completed documentary review."""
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


def coverage(observations, identification, industrial, *, history=None):
    """Keep live reachability, historical protocol evidence and acquisition gaps distinct."""
    identification = identification or {}
    inventory = identification.get("inventory") or {}
    operational = identification.get("operational") or {}
    totals = dict.fromkeys(("industrial", "non_industrial", "unidentified"), 0)
    sources = {row["reference"] for row in inventory.get("sources", ()) if row.get("origin") != "simulated"}
    endpoints = [row for row in inventory.get("endpoints", ()) if sources.intersection(row["references"])]
    for row in endpoints:
        totals[inventory_class(row)] += 1
    management = sorted({f"{row['application'].upper()} on {row['port']}/{row['transport']}"
                         for row in endpoints if row["side"] == "target_service" and row["state"] == "open"
                         and row["application"] in MANAGEMENT_CANDIDATES})
    historical = {}
    for item in operational.get("protocols", ()):
        historical.setdefault(item["application"], set()).update(item["references"])
    split_inventory = identification.get("inventory_reused_from")
    capture_refs = {source["reference"]: (source["reference"] if split_inventory else
                                          source.get("asset_source", source["reference"]))
                    for source in inventory.get("sources", ()) if source.get("origin") != "simulated"}
    for item in inventory.get("protocols", ()):
        refs = {capture_refs[reference] for reference in item["references"] if reference in capture_refs}
        if refs:
            historical.setdefault(item["application"], set()).update(refs)
    protocols = {
        "modbus_tcp_device_identification": "modbus_tcp",
        "opc_ua_tcp_hello_ack": "opc_ua",
        "mqtt311_connect_connack": "mqtt",
        "http_request_response": "http",
    }
    captures = operational.get("captures", ()) or ([(identification.get("capture") or {})] if identification.get("capture") else ())
    for capture in captures:
        if capture.get("origin") == "simulated":
            continue
        for flow in capture.get("flows", ()):
            for event in flow.get("structural_observations", ()):
                if event in protocols:
                    historical.setdefault(protocols[event], set()).add(capture.get("reference", "classic-pcap"))
    protocol_step = ("Review capture direction, date and decoder receipts before treating the protocol as current."
                     if historical else "Attach an authorized packet capture or protocol-monitor export. Port hints do not identify applications.")
    fields = (industrial or {}).get("fields", {})
    missing = [field for field in ("manufacturer", "hardware_model", "firmware")
               if not fields.get(field, {}).get("value") or
               not any(row.get("origin") != "simulated" and row.get("source") != "simulated"
                       and row.get("freshness", "undated") == "recent"
                       for row in fields[field].get("observations", ()))]
    identity_step = ("Device identity · Attach a recent target-bound engineering export covering "
                     + ", ".join(field.replace("_", " ") for field in missing) + "."
                     if missing else "Device identity · Compare the recorded model and firmware with independent engineering evidence.")
    records = operational.get("cve_records", ())
    stored = (*operational.get("stored_advisories", ()), *((industrial or {}).get("stored_advisories", ())))
    if any(row["disposition"] == "potentially_applicable" for row in records):
        advisory_step = "Verify the candidate in the official notice against the as-built product and firmware before planning remediation."
    elif any(row["disposition"] in {"excluded_version", "unmatched_product"} for row in records):
        advisory_step = "Review the official record and its product or version exclusion. Coverage is limited to the approved records."
    elif records or stored:
        advisory_step = "Refresh the target-bound product and firmware evidence and compare it with the current official record."
    else:
        advisory_step = "Attach approved official CVE records with the engineering identity for an offline applicability comparison."
    services = analyze_services(observations, identification)
    inventory_step = None
    if management:
        inventory_step = ("Compare reported management service candidates (" + ", ".join(management[:4])
                          + ") with approved access rules and review them with the asset owner.")
    elif any(row["classification"] in {"unidentified", "mixed"} for row in services):
        inventory_step = "Use an approved monitor export to investigate unidentified endpoints and verify their roles."
    elif not endpoints:
        inventory_step = "Attach an existing authorized inventory or monitoring export to establish service coverage."
    return {
        "current_tcp": [{"port": row.port, "state": row.state} for row in observations if row.origin == "live"],
        "historical_protocols": [{"application": app, "references": sorted(refs)} for app, refs in sorted(historical.items())],
        "protocol_next_step": protocol_step,
        "identity_next_step": identity_step,
        "advisory_next_step": advisory_step,
        "inventory_next_step": inventory_step,
        "services": services,
        "managed_inventory": identification.get("managed_inventory"),
        "inventory_totals": totals,
        "saved_evidence": identification.get("reused_from"),
        "saved_inventory": split_inventory,
        "stored_advisories": stored,
        "history": history,
    }
