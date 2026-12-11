"""Read-only, human-readable projections of existing assessment report schemas."""
from dataclasses import dataclass
from datetime import UTC, datetime
import json

from .adaptive_state import IDENTITY_FIELDS
from .presentation import assessment_summary, recorded_transport_lines
from .evidence_index import industrial_observations, inventory_observations
from .inventory_import import inventory_class


@dataclass(frozen=True)
class Section:
    title: str
    paragraphs: tuple[str, ...] = ()
    columns: tuple[str, ...] = ()
    rows: tuple[tuple[str, ...], ...] = ()


def label(value, default="Unknown") -> str:
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        return "Yes" if value else "No"
    return str(value).replace("_", " ")


def _members(value):
    return [item for item in (value or ()) if isinstance(item, dict)] if isinstance(value, (tuple, list)) else []


def _text(value):
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, ensure_ascii=False)
    return label(value) if value is None else str(value)


def _joined(values):
    return ", ".join(label(value) for value in (values or ()))


def _date(value):
    try:
        return datetime.fromisoformat(value)
    except (ValueError, TypeError):
        return None


def evidence_sections(report: dict) -> tuple[Section, ...]:
    state = report.get("assessment_state") or {}
    items = [
        Section(f"Evidence {index} · {label(row.get('field'))}", (
            f"Value: {_text(row.get('value'))}",
            f"Confidence: {label(row.get('confidence'))} · Source: {label(row.get('source'))}",
            f"Reference: {row.get('evidence_ref') or 'None recorded'}",
        ))
        for index, row in enumerate(_members(state.get("facts")), 1) if row.get("confidence") != "unknown"
    ]
    siemens = report.get("siemens") or {}
    for field, info in (siemens.get("fields") or {}).items():
        for row in _members(info.get("observations")):
            items.append(Section(f"Siemens evidence · {label(field)}", (
                f"Value: {_text(row.get('value'))}",
                f"Confidence: {label(row.get('confidence'))} · Source: {label(row.get('source'))}",
                f"Reference: {row.get('evidence_ref') or 'None recorded'}",
                f"Observed: {row.get('observed_at') or 'Unknown'}",
            )))
    for index, field, row in industrial_observations(state, report.get("industrial")):
        items.append(Section(f"Evidence {index} · {label(field)}", (
            f"Value: {_text(row.get('value'))}",
            f"Confidence: {label(row.get('confidence'))} · Source: {label(row.get('source'))}",
            f"Reference: {row.get('reference') or 'None recorded'}"
            + (" · recorded simulator validation" if row.get("validation") == "loopback_diagnostic" else ""),
            f"Observed: {row.get('observed_at') or 'Unknown'}",
        )))
    identification = report.get("identification") or {}
    capture = identification.get("capture") or {}
    diagnostics = identification.get("diagnostic_export") or {}
    operational = identification.get("operational") or {}
    if operational:
        items.append(Section("Operational acquisition receipts", (
            "Manifest origin and acquisition grouping are operator declarations. Direct imports share conservative traffic grouping.",
            "Target association uses a recorded address when available. Diagnostics without an address use explicit operator association.",
            "Digests bind the imported bytes.",
        ), ("Reference", "Acquisition", "Format", "Origin", "Association", "Freshness", "Acquired at", "SHA-256"), tuple((
            row["reference"], row["acquisition"], row["format"], row["origin"],
            label(row.get("association"), "Manifest bound"), row["freshness"], label(row["acquired_at"]), row["sha256"],
        ) for row in operational["sources"])))
        for row in operational["captures"]:
            items.append(Section(f"Classic PCAP · {row['reference']}", (
                f"{row['scoped_packets']} of {row['packets_read']} packets matched the authorized IP.",
            ), ("Direction", "Port", "Service", "Confidence"), tuple((
                label(flow.get("direction")), label(flow.get("target_port")), label(flow.get("service")),
                label(flow.get("confidence")),
            ) for flow in row["flows"])))
    inventory = identification.get("inventory") or {}
    if inventory:
        items.append(Section("Inventory source provenance", (),
                             ("Reference", "Format", "Origin", "Acquisition", "SHA-256", "In scope", "First evidence", "Last evidence"),
                             tuple((row["reference"], row["format"], label(row.get("origin", "imported")),
                                    f"Managed Nmap {row['tool_version']}" if row.get("adapter") == "managed_nmap"
                                    and row.get("tool_version") else label(row.get("adapter")),
                                    row["sha256"], label(row["matched_target"]),
                                    label(row["first_observed"]), label(row["last_observed"]))
                                   for row in inventory["sources"])))
        items.extend(Section(f"Evidence {index} · Inventory endpoint", (
            f"{row['port']}/{row['transport']} · {label(row['side'])} · {label(row['state'])}",
            f"Application: {label(row['application'])} · Basis: {label(row['basis'])}",
            "Source: " + ", ".join(f"{key} ({count} matching rows)" for key, count in row["references"].items()),
        )) for index, row in inventory_observations(state, inventory))
    if capture:
        items.append(Section("Offline packet capture", (
            f"{capture.get('scoped_packets', 0)} of {capture.get('packets_read', 0)} packets matched scope. "
            f"Origin: {label(capture.get('origin'))}.",
        ), ("Direction", "Port", "Service", "Confidence"), tuple((
            label(row.get("direction")), label(row.get("target_port")), label(row.get("service")),
            label(row.get("confidence")) + (
                " · " + _joined(row["structural_observations"]) if row.get("structural_observations") else ""
            ),
        ) for row in _members(capture.get("flows")))))
    if diagnostics:
        items.append(Section("Diagnostic export", (
            f"{diagnostics.get('supported_fields', 0)} OPC UA DI fields · {label(diagnostics.get('status'))}.",
        )))
    return tuple(items)


def _identity(report: dict) -> Section:
    siemens = report.get("siemens") or {}
    fields = siemens.get("fields") or {}
    device = report.get("device") or {}
    rows = []
    field_names = {"device_family": "product_family", "hardware_model": "product_model"}
    for field, attribute in IDENTITY_FIELDS.items():
        info = fields.get(field_names.get(field, field)) or {}
        observations = _members(info.get("observations"))
        provenance = tuple(dict.fromkeys(
            f"{label(row.get('source'))} ({label(row.get('confidence'))})" for row in observations
        ))
        raw_value = info.get("value") if observations else device.get(attribute)
        value = label(raw_value) if field == "device_family" else _text(raw_value)
        if info.get("status") == "conflicting":
            value = "Conflicting sources"
        source = ", ".join(provenance) or (label(device.get("origin")) if device.get(attribute) else "Unavailable")
        name = {"cpu_model": "CPU model"}.get(field, label(field).capitalize())
        rows.append((name, value, source))
    return Section("Device intelligence", (
        "Independent device identity validation is unavailable.",
    ), ("Field", "Value", "Provenance"), tuple(rows))


def _generic_identity(report):
    industrial = report.get("industrial")
    if not industrial:
        return ()
    rows = []
    for field, info in industrial["fields"].items():
        value = "Conflicting sources" if info["status"] == "conflicting" else _text(info["value"])
        provenance = ", ".join(dict.fromkeys(
            f"{item['source']} · {item['reference']}" for item in info["observations"]
        ))
        quality = info.get("quality")
        rows.append((label(field).capitalize(), value,
                     (label(quality).capitalize() + " · " if quality else "") + (provenance or "Unavailable")))
    return (Section("Generic device and encryption evidence",
                    ("Recorded evidence requires independent verification on physical devices.",),
                    ("Field", "Value", "Provenance"), tuple(rows)),)


def _finding_rows(entries):
    rows = []
    for item in entries or ():
        if not isinstance(item, dict):
            rows.append((str(item), "Unknown", "", ""))
            continue
        evidence = item.get("evidence_id") or item.get("evidence_ref") or item.get("source")
        rows.append((
            str(item.get("title") or item.get("cve") or item.get("id") or "Finding"),
            label(item.get("severity")),
            str(item.get("description") or item.get("explanation") or ""),
            " · ".join(filter(None, (f"Evidence {evidence}" if evidence else "",
                                      label(item.get("remediation") or item.get("recommended_action"), "")))),
        ))
    return tuple(rows)


def advisory_sections(report: dict) -> Section:
    rows = []
    for row in _members(report.get("advisory_candidates")):
        rows.append((str(row.get("id") or "Unknown"), "Unverified applicability", "Unknown",
                     _joined(row.get("catalog_sources")) or "Local catalog match"))
    for entry in _members((report.get("siemens") or {}).get("advisories")):
        row = entry.get("advisory") or {}
        notes = " · ".join(filter(None, (
            _joined(entry.get("reasons")), row.get("remediation"), row.get("source_reference"),
        )))
        rows.append((str(row.get("identifier") or "Unknown"), label(entry.get("disposition")),
                     label(row.get("severity")), notes))
    for row in _members((report.get("industrial") or {}).get("advisory_candidates")):
        state = report.get("assessment_state") or {}
        indices = [str(index) for index, field, _ in industrial_observations(state, report.get("industrial"))
                   if field in (row.get("identity_fields") or ())]
        notes = " · ".join(filter(None, (row.get("remediation"), row.get("published_at"), row.get("source"),
                                           "Evidence " + ", ".join(indices) if indices else "")))
        rows.append((_text(row.get("identifier")), label(row.get("applicability")),
                     label(row.get("severity")), notes))
    operational = (report.get("identification") or {}).get("operational") or {}
    state = report.get("assessment_state") or {}
    for entry in operational.get("cve_records", ()):
        indices = [str(index) for index, field, _ in industrial_observations(state, report.get("industrial"))
                   if field in entry["identity_fields"]]
        comparison = {"saved_record": "Saved comparison, reusing unchanged recent identity",
                      "official_public_record": "Compared with official public record"}.get(entry.get("comparison_origin"))
        notes = " · ".join(filter(None, (label(entry.get("relevance")), entry["remediation"], entry["official_reference"], comparison,
                                           "Evidence " + ", ".join(indices) if indices else "")))
        rows.append((entry["identifier"], label(entry["disposition"]), "Unknown", notes))
    current_ids = {row[0] for row in rows}
    for entry in (state.get("coverage") or {}).get("stored_advisories", ()):
        if entry["identifier"] not in current_ids:
            rows.append((entry["identifier"], "Historical comparison", "Unknown",
                         " · ".join((label(entry["disposition"]), entry["reference"]))))
    return Section("Advisory applicability", (
        "Advisory matches require independent applicability verification." if rows else "No advisory candidates recorded.",
    ), ("Advisory", "Disposition", "Severity", "Evidence and remediation"), tuple(rows))


def operation_summary(report: dict) -> str:
    origin = report.get("origin")
    observations = _members(report.get("observations"))
    attempts = sum(row.get("state") != "not_observed" for row in observations)
    capability = (report.get("capabilities") or {}).get("tcp_connect")
    if ((report.get("identification") or {}).get("managed_inventory")):
        if (report.get("stop_reason") or report.get("reason")) == "no_scoped_observations":
            return "No scoped observations. Passive review provided no target coverage. No target traffic was sent."
        return "Passive inventory assessment. No target traffic was sent."
    if report.get("industrial") and not attempts and origin != "live":
        return "Local industrial evidence was processed. No target traffic was sent."
    if origin == "live":
        operation = "Isolated Lab TCP discovery" if (report.get("scope") or {}).get("lab_discovery") else "Active TCP connectivity"
        return f"{operation}. {attempts} connection attempt(s) recorded. No application payload was sent."
    if origin == "simulated" or capability == "mocked":
        return f"{attempts} simulated observation(s) recorded. No target traffic was sent."
    if origin == "imported":
        return "Local evidence was processed. No target traffic was sent."
    if report.get("summary"):
        return "Passive inventory analysis. No target traffic was sent."
    return "No completed network operation was recorded."


def report_sections(report: dict, *, target: str | None = None) -> tuple[Section, ...]:
    state = report.get("assessment_state") or {}
    observations = _members(report.get("observations"))
    observed = sum(row.get("state") != "not_observed" for row in observations)
    scope = report.get("scope") or {}
    summary = report.get("summary") or {}
    inventory = "findings" in report and not report.get("assessment_kind")
    finding_rows = _finding_rows(report.get("findings") if inventory else report.get("confirmed_findings"))
    advisories = advisory_sections(report)
    started = _date(report.get("started_at") or summary.get("generated_at_utc"))
    updated = _date(report.get("updated_at"))
    elapsed = "Not recorded"
    if started and updated and (started.tzinfo is None) == (updated.tzinfo is None):
        elapsed = f"{max(0, (updated - started).total_seconds()):.2f} seconds"
    if started and started.tzinfo is not None:
        started = started.astimezone(UTC)
    subject = target or report.get("alias") or report.get("target_ref") or ("Inventory" if inventory else "Unknown")
    reasons = report.get("stop_reason") or report.get("reason")
    status = label(report.get("status"), "Unavailable").capitalize()
    details = (
        f"Target: {subject}",
        f"Started: {started.strftime('%Y-%m-%d %H:%M:%S UTC') if started else 'Not recorded'} · Duration: {elapsed}",
        f"Profile: {label(report.get('profile') or scope.get('profile'))} · Mode: {label(report.get('mode'))}",
        f"Scoped TCP ports: {_joined(scope.get('requested_ports')) or ('None (offline)' if scope.get('requested_ports') == [] else 'Not recorded')}"
        + (f" · Budget: {scope['observation_budget_ms']} ms" if 'observation_budget_ms' in scope else ""),
        f"Completion: {label(reasons).capitalize() if reasons else status}",
        f"Completed offline checks: {len(state.get('completed_checks') or ())} · "
        f"Blocked checks: {len(state.get('blocked_checks') or ())}",
    )
    network = tuple((
        f"{label(row.get('port'))}/tcp", label(row.get("state")).capitalize(),
        str(row.get("protocol_hint") or "Unknown"),
        label(row.get("protocol_hint_confidence") or ("hypothesis" if row.get("protocol_hint") else "unavailable")),
        f"{label(row.get('confidence'))} · {label(row.get('origin'))}",
    ) for row in observations)
    imported = (report.get("identification") or {}).get("inventory")
    imported_sections = ()
    if imported:
        imported_sections = (Section("Imported network inventory", (
            f"{len(imported['sources'])} source file(s) · {len(imported['endpoints'])} scoped endpoint observation(s).",
            "Endpoint roles describe the recorded traffic. Several exports can derive from the same capture.",
            *(f"{row['application']} decoder labels · {', '.join(row['formats'])}"
              for row in imported.get("protocols", ())),
        ), ("Evidence", "Endpoint", "Role", "State", "Application", "Class", "Basis", "References"), tuple((
            str(index), f"{row['port']}/{row['transport']}", label(row["side"]), label(row["state"]),
            label(row["application"]), label(inventory_class(row)), label(row["basis"]),
            ", ".join(f"{key} ({count})" for key, count in row["references"].items()),
        ) for index, row in inventory_observations(state, imported))),)
    operational = (report.get("identification") or {}).get("operational") or {}
    operational_sections = ()
    if operational:
        sources = operational["sources"]
        scope_rows = tuple((row["reference"], row["format"], row["origin"], row["freshness"],
                            label(row.get("last_observed") or row["acquired_at"])) for row in sources)
        operational_sections = (Section("Operational evidence", (
            "Historical exports and current TCP observations are shown separately.",
            "Simulated identity is excluded from operational device and advisory decisions.",
            *(("Repeated files skipped: " + str(operational["duplicate_files_skipped"]),)
              if operational.get("duplicate_files_skipped") else ()),
        ), ("Reference", "Format", "Origin", "Freshness", "Last observed or acquired"), scope_rows),)
        prefixes = [f"{row['reference']} · first {row['capture_prefix_limit']} capture frames at most."
                    for row in sources if row.get("capture_prefix_limit")]
        if prefixes:
            operational_sections += (Section("Bounded capture sampling", tuple(prefixes)),)
        if operational.get("envelopes"):
            operational_sections += (Section("Historical transport envelopes", (
                "Envelope decoding establishes transport framing. Device identity and application protocol require separate evidence.",
            ), ("Envelope", "Matching rows by receipt"), tuple((
                name.upper(), ", ".join(f"{key} ({count})" for key, count in refs.items()),
            ) for name, refs in operational["envelopes"].items())),)
        if operational["protocols"]:
            operational_sections += (Section("Protocol acquisition support", (
                "Several export formats can represent one acquisition. Decoder labels are historical observations.",
            ), ("Protocol", "Recent operational acquisitions", "Receipts"), tuple((
                row["application"], str(row["recent_operational_acquisitions"]), ", ".join(row["references"]),
            ) for row in operational["protocols"])),)
    comparison = operational.get("equipment_validation")
    if comparison:
        counts = " · ".join(f"{label(name).capitalize()}: {count}" for name, count in comparison["counts"].items())
        operational_sections += (Section("Engineering reference comparison", (
            counts,
            "The reference was supplied by the operator. Physical interoperability remains unverified.",
            f"Reference SHA-256: {comparison['reference_sha256']}",
        ), ("Field", "Engineering reference", "Assessment", "Result", "Evidence"), tuple((
            label(row["field"]).capitalize(), label(row["reference_value"]), label(row["assessment_value"]),
            label(row["result"]), ", ".join(row["evidence"]) or "None",
        ) for row in comparison["fields"])),)
    assessment_sections = ()
    coverage_lines = assessment_summary(state)
    if coverage_lines:
        assessment_sections = (Section("Assessment coverage", tuple(coverage_lines)),)
    services = (state.get("coverage") or {}).get("services") or ()
    if services:
        assessment_sections += (Section("Reconciled service inventory", (
            "Service candidates retain their source basis. A recorded exchange describes the captured protocol interaction.",
        ), ("Endpoint", "Class", "States", "Service evidence", "Selected offline review"), tuple((
            f"{row['port']}/{row['transport']}", label(row["classification"]),
            _joined([f"{label(item['state'])} ({label(item['basis'])}, {label(item['role'])})" for item in row["states"]]),
            _joined([f"{item['application']} ({label(item['basis'])})" for item in row["candidates"]]) or "Unknown",
            _joined([label(item["name"]) for item in row["modules"]]) or "Unselected",
        ) for row in services)),)
    earlier = (state.get("coverage") or {}).get("earlier_inventory")
    if earlier:
        assessment_sections += (Section("Earlier authorized service inventory",
                                        (f"Original session {earlier['session']}.",),
                                        ("Endpoint", "Class", "Service evidence"), tuple(
            (f"{row['port']}/{row['transport']}", label(row["classification"]),
             _joined([f"{item['application']} ({label(item['basis'])})" for item in row["candidates"]]) or "Unknown")
            for row in earlier["services"]
        )),)
    if state.get("reviews"):
        assessment_sections += (Section("Offline reviews", (), ("Review", "Outcome", "Next step", "References"), tuple((
            label(row["check"]), label(row["status"]), row["detail"], ", ".join(row["references"]) or "None",
        ) for row in state["reviews"])),)
    recommended = []
    for row in _members(report.get("recommendations")):
        parts = [label(row.get("code")).capitalize(), str(row.get("rationale") or "")]
        prerequisites = _joined(row.get("prerequisites"))
        if prerequisites:
            parts.append(f"Prerequisites: {prerequisites}.")
        if row.get("expected_impact"):
            parts.append(f"Impact: {row['expected_impact']}.")
        recommended.append(" ".join(filter(None, parts)))
    explanations = (
        f"{subject} · {status}. {operation_summary(report)}",
        f"{observed} network observation(s) · {len(finding_rows)} "
        f"{'inventory' if inventory else 'confirmed'} finding(s) · {len(advisories.rows)} advisory record(s).",
        ("Inventory findings are based on declared inputs." if inventory else
         "A completed run does not establish a device identity or confirm a vulnerability."),
    )
    limits = tuple(str(item) for item in (report.get("limitations") or ())) or (
        "Active industrial identification and application protocol checks are unavailable.",
        "Check the evidence before relying on identity or advisory applicability.",
    )
    return (
        Section("Executive summary", explanations),
        Section("Assessment details", details),
        Section("Network observations", tuple(recorded_transport_lines(report)) + (
                    () if network else ("No target network observations recorded.",)),

                ("Port", "State", "Protocol hint", "Hint confidence", "Observation"), network),
        *assessment_sections,
        *operational_sections,
        *imported_sections,
        *_generic_identity(report),
        _identity(report),
        Section("Inventory findings" if inventory else "Confirmed findings",
                () if finding_rows else ("No confirmed findings recorded.",),
                ("Finding", "Severity", "Explanation", "Evidence and remediation"), finding_rows),
        advisories,
        Section("Recommendations", tuple(recommended) or ("No defensive recommendations recorded.",)),
        Section("Limitations", limits),
    )
