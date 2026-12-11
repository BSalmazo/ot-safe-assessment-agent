"""Shared presentation data for terminal and future Web adapters."""
from dataclasses import asdict

from .contracts import RunEvent
from .inventory_import import inventory_class
from .target_models import TargetResult

UNAVAILABLE = ("active OT identification", "active application protocol checks", "automatic online product-to-CVE discovery")


def event_text(event: RunEvent) -> str:
    if event.operation:
        item = event.operation
        return f"{item['tool']} · {item['description']} · {item['status']}" + (
            f" · {item['result']}" if item["result"] else "")
    if event.stage == "authorized":
        return f"Authorized · {event.total} port(s) in scope" if event.total else "Authorized · local evidence only"
    if event.stage == "evidence_imported":
        return "Imported and correlated scoped evidence"
    if event.stage == "monitor_ready":
        return "Collecting passive observations on the approved interface"
    if event.stage == "nmap_running":
        return "Running the approved Nmap TCP connect profile"
    if event.stage == "observation":
        return f"Observed {event.completed}/{event.total} port(s)"
    if event.stage == "validating":
        return "Validating scope"
    return f"{event.status}" + (f" · {event.reason}" if event.reason else "")


def result_view(result: TargetResult) -> dict:
    return {
        "run_id": result.run.run_id,
        "status": result.run.status,
        "reason": result.run.reason,
        "authorized": result.authorized,
        "origin": result.origin,
        "report_path": str(result.run.report_path) if result.run.report_path is not None else None,
        "assessment_state": result.assessment_state,
        "siemens": result.siemens,
        "identification": result.identification,
        **({"industrial": result.industrial} if result.industrial is not None else {}),
        "observations": [asdict(item) | {
            "protocol_hint_confidence": "hypothesis" if item.protocol_hint else None
        } for item in result.observations],
        "device": asdict(result.device) | {"confidence": "declared"} if result.device else None,
        "advisory_candidates": [{"id": item, "confidence": "hypothesis"} for item in result.advisories],
        "confirmed_findings": [],
        "recommendations": [asdict(item) for item in result.recommendations],
        "unavailable_capabilities": UNAVAILABLE,
    }


def recorded_transport_lines(view: dict) -> list[str]:
    fields = (view.get("industrial") or {}).get("fields") or {}
    protocol = (fields.get("protocol_family") or {}).get("value")
    if not protocol:
        return []
    encryption = (fields.get("encryption") or {}).get("value") or "unknown"
    observations = fields["protocol_family"].get("observations") or ()
    provenance = ", ".join(dict.fromkeys(item["source"] for item in observations))
    return [f"Recorded transport · {protocol.replace('_', ' ')} · {encryption} · {provenance or 'unknown source'}"]


def service_lines(view: dict) -> list[str]:
    return [
        f"{row['port']}/tcp {row['state']} ({row['confidence']}, {row['origin']})"
        + (f" · protocol hypothesis: {row['protocol_hint']}" if row["protocol_hint"] else "")
        for row in view["observations"]
    ]


def reconciled_service_lines(view: dict, *, limit=None) -> list[str]:
    services = ((view.get("assessment_state") or {}).get("coverage") or {}).get("services") or ()
    if not services:
        return []
    lines = ["Service inventory"]
    for row in services[:limit]:
        candidates = row["candidates"]
        application = (f"{candidates[0]['application']} ({candidates[0]['basis'].replace('_', ' ')})"
                       if candidates else "application unknown")
        states = ", ".join(dict.fromkeys(item["state"].replace("_", " ") for item in row["states"]))
        lines.append(f"  {row['port']}/{row['transport']} · {states} · "
                     f"{row['classification'].replace('_', ' ')} · {application}")
    if limit is not None and len(services) > limit:
        lines.append(f"  {len(services) - limit} more endpoint(s) in the saved report.")
    return lines


def finding_lines(view: dict) -> list[str]:
    device = view["device"]
    return (
        [f"Declared device: {device['family'] or 'unknown'} · firmware {device['firmware'] or 'unknown'} · {device['origin']}"]
        if device else []
    ) + [
        f"Advisory candidate: {candidate['id']} ({candidate['confidence']})"
        for candidate in view["advisory_candidates"]
    ]


def identification_lines(view: dict) -> list[str]:
    identification = view.get("identification")
    if identification is None:
        return []
    lines = []
    diagnostic = identification["diagnostic_export"]
    if diagnostic is not None:
        lines.append(f"Diagnostic import: {diagnostic['supported_fields']} OPC UA DI observations · {diagnostic['status']}")
    capture = identification["capture"]
    if capture is not None:
        lines.append(f"Offline PCAP ({capture['origin']}): {capture['scoped_packets']}/{capture['packets_read']} target packets")
        lines.extend(
            f"  {flow['direction']} {flow['transport']}/{flow['target_port']} · {flow['peer_ref']} · "
            f"{flow['service'] or 'unknown service'} ({flow['confidence']})"
            for flow in capture["flows"]
        )
        lines.append("PCAP identity and firmware: unknown")
    if lines:
        lines.append("Independently validated service identity: unavailable")
    return lines




def operational_lines(view: dict) -> list[str]:
    operational = (view.get("identification") or {}).get("operational")
    if not operational:
        return []
    sources = operational["sources"]
    lines = ["Operational evidence · historical observations"]
    lines.extend(
        f"  {item['reference']} · {item['acquisition']} · {item['format']} · {item['origin']} · "
        f"{item['freshness']} · {item['acquired_at'] or 'date unavailable'}"
        + (" · target absent" if item.get("matched_target") is False else "")
        for item in sources
    )
    lines.extend(
        f"  {row['reference']} · {row['scoped_packets']} scoped classic PCAP packet(s)"
        for row in operational["captures"]
    )
    lines.extend(
        f"  {row['identifier']} · {row['disposition'].replace('_', ' ')} · {row['official_reference']}"
        for row in operational["cve_records"]
    )
    return lines


def equipment_lines(view):
    operational = (view.get("identification") or {}).get("operational") or {}
    comparison = operational.get("equipment_validation")
    if not comparison:
        return []
    return ["Engineering reference comparison · physical interoperability unverified"] + [
        f"  {row['field'].replace('_', ' ')} · {row['result'].replace('_', ' ')}"
        f" · assessment {row['assessment_value'] or 'unknown'} · reference {row['reference_value'] or 'unknown'}"
        for row in comparison["fields"]
    ]


def inventory_lines(view: dict) -> list[str]:
    inventory = (view.get("identification") or {}).get("inventory")
    if not inventory:
        return []
    lines = ["Imported network inventory"]
    lines.extend(
        f"  {row['application']} · decoder labels from {', '.join(row['formats'])}"
        for row in inventory.get("protocols", ())
    )
    lines.extend(
        f"  {item['reference']} · {item['format']} · {item.get('origin', 'imported')} · "
        + ("matched target" if item["matched_target"] else "no matching records")
        for item in inventory["sources"]
    )
    lines.extend(
        f"  {row['port']}/{row['transport']} · {row['side'].replace('_', ' ')} · {row['state'].replace('_', ' ')}"
        f" · {row['application'] or 'unknown application'} · {inventory_class(row).replace('_', ' ')}"
        f" · {row['basis'].replace('_', ' ')}"
        f" · {', '.join(row['references'])}"
        for row in inventory["endpoints"]
    )
    return lines

def siemens_lines(view: dict) -> list[str]:
    siemens = view.get("siemens")
    if siemens is None:
        return []
    lines = [f"Siemens device intelligence · {siemens['identity_status']}"]
    for field, info in siemens["fields"].items():
        if info["value"] is None and not info["observations"]:
            continue
        lines.append(f"{field.replace('_', ' ').capitalize()}: {info['value'] if info['value'] is not None else 'conflicting'}")
        lines.extend(
            f"  {item['value']} · {item['confidence']} · {item['source']} · "
            f"{item['observed_at'] or 'time unknown'} · {item['evidence_ref']}"
            for item in info["observations"]
        )
    missing = [field for field, info in siemens["fields"].items() if info["status"] == "unknown"]
    if missing:
        lines.append("Unknown Siemens fields: " + ", ".join(missing))
    lines.extend(
        f"Siemens advisory {item['advisory']['identifier']}: {item['disposition']} · "
        + ", ".join(item["reasons"])
        for item in siemens["advisories"]
    )
    lines.append("Available: normalized evidence import and offline advisory evaluation")
    lines.append("Unavailable: live PLC/simulator identity, native export parsing and raw packet decoding")
    return lines


def assessment_summary(state: dict) -> list[str]:
    coverage = state.get("coverage")
    if not coverage:
        return []
    current = coverage["current_tcp"]
    historical = coverage["historical_protocols"]
    history = coverage.get("history")
    lines = [
        "Current TCP · " + (", ".join(f"{row['port']} {row['state'].replace('_', ' ')}" for row in current)
                            if current else "no live observation"),
        "Historical protocols · " + (", ".join(row["application"] for row in historical) if historical else "no decoder evidence"),
    ]
    if history:
        lines.append("Linked earlier session · " + (
            ", ".join(f"TCP {row['port']} {row['state'].replace('_', ' ')}" for row in history["tcp"])
            if history["tcp"] else "no live TCP result in that session"
        ))
        if history.get("historical_protocols"):
            lines.append("Earlier protocol evidence · " + ", ".join(
                row["application"] for row in history["historical_protocols"]
            ))
    saved = coverage.get("saved_evidence")
    if saved:
        lines.append(f"Reused saved evidence · session {saved['session']} · recorded {saved['recorded_at']}")
    saved_inventory = coverage.get("saved_inventory")
    if saved_inventory:
        lines.append(f"Reused inventory · session {saved_inventory['session']} · recorded {saved_inventory['recorded_at']}")
    earlier = coverage.get("earlier_inventory")
    if earlier:
        lines.append(f"Earlier authorized inventory · {len(earlier['services'])} endpoint(s) · session {earlier['session']}")
    totals = coverage.get("inventory_totals") or {}
    if sum(totals.values()):
        lines.append("Operational inventory observations · " + " · ".join(
            f"{count} {kind.replace('_', ' ')}" for kind, count in totals.items()
        ))
    managed = coverage.get("managed_inventory")
    if managed:
        lines.append(f"Passive sources · workspace inbox {managed['inbox'].replace('_', ' ')} · "
                     f"loopback listener table {managed['local_listeners'].replace('_', ' ')}")
        if managed.get("monitor"):
            lines.append("Approved monitor · " + managed["monitor"].replace("_", " "))
        if managed.get("managed_capture"):
            lines.append("Managed passive capture · " + managed["managed_capture"].replace("_", " "))
        if managed.get("capture_dropped_packets"):
            lines.append(f"The kernel dropped {managed['capture_dropped_packets']} capture packet(s). Coverage is incomplete.")
        if managed.get("registered_diagnostic"):
            lines.append("Registered diagnostic export · " + managed["registered_diagnostic"])
        if managed.get("rejected_files"):
            lines.append(f"Evidence files rejected · {managed['rejected_files']}. Review the inventory source input.")
    research = coverage.get("public_research")
    if research:
        lines.append("Official public research · " + (research.get("identifier", "") + " ").lstrip() +
                     research["availability"].replace("_", " "))
    if coverage.get("services"):
        services = coverage["services"]
        kinds = ["industrial", "non_industrial", "unidentified", "mixed"]
        if any(row["classification"] == "not_established" for row in services):
            kinds.append("not_established")
        counts = {kind: sum(row["classification"] == kind for row in services)
                  for kind in kinds}
        lines.append(f"{len(services)} distinct scoped endpoint(s) · " + " · ".join(
            f"{count} {kind.replace('_', ' ')}" for kind, count in counts.items()))
        modules = sorted({item["name"].replace("_", " ") for row in services for item in row["modules"]})
        if modules:
            lines.append("Selected offline evidence reviews · " + ", ".join(modules))
    if coverage.get("inventory_next_step"):
        lines.append(coverage["inventory_next_step"])
    lines.extend((coverage["protocol_next_step"], coverage["identity_next_step"]))
    if coverage.get("advisory_next_step"):
        lines.append(coverage["advisory_next_step"])
    if coverage.get("lab_limit"):
        lab = coverage.get("lab_discovery")
        if lab:
            tool = " ".join(filter(None, (lab.get("tool", "Lab"), lab.get("tool_version"))))
            lines.append(f"{tool} TCP coverage · {lab['attempted']}/{lab['scoped']} reported · "
                         f"{lab['open']} open · {lab['refused']} refused · {lab['inconclusive']} inconclusive")
        lines.append(coverage["lab_limit"])
    return lines


def recommendation_lines(view: dict) -> list[str]:
    groups = {"Exposure and access": [], "Device evidence": [], "Advisory follow-up": []}
    for item in view["recommendations"]:
        code = item["code"]
        category = ("Advisory follow-up" if "advis" in code or "applicability" in code or "remediation" in code else
                    "Exposure and access" if any(word in code for word in ("access", "exposure", "configuration", "port")) else
                    "Device evidence")
        groups[category].append("• " + item["rationale"] + (
            "\n  Needed · " + ", ".join(item["prerequisites"]) if item["prerequisites"] else ""
        ))
    return [part for heading, items in groups.items() if items for part in (heading, *items)]


def industrial_lines(view: dict) -> list[str]:
    industrial = view.get("industrial") or {}
    if not industrial:
        return []
    lines = ["Generic industrial evidence"]
    for field, info in industrial["fields"].items():
        value = "Conflicting sources" if info["status"] == "conflicting" else info["value"] or "Unknown"
        lines.append(f"{field.replace('_', ' ').capitalize()}: {value}")
        lines.extend(
            f"  {item['source']} · {item['reference']} · {item['observed_at']}"
            for item in info["observations"]
        )
    for item in industrial["advisory_candidates"]:
        lines.append(f"Advisory {item['identifier']} · {item['applicability'].replace('_', ' ')}")
    return lines
