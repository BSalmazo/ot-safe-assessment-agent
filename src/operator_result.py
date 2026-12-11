"""Small operator-facing projections of the recorded assessment."""
from .assessment_review import MODE_LABELS
from .report_view import Section, label

REASONS = {
    "no_scoped_observations": "No eligible target evidence was available.",
    "lab_requires_loopback_only_namespace": "Start the disconnected Isolated Lab to run Nmap.",
    "nmap_dependency_unavailable": "System Nmap is missing. Open Tools → Dependencies.",
    "budget_exhausted": "The approved time budget expired.",
}
BASIS = {
    "port_hint": "port hypothesis",
    "external_probe_claim": "imported claim",
    "decoder_observation": "decoder evidence",
    "recorded_exchange": "verified exchange",
}


def service_rows(view):
    state = view.get("assessment_state") or {}
    return (state.get("coverage") or {}).get("services") or [
        {"transport": "tcp", "port": row["port"], "classification": "unidentified",
         "states": [{"state": row["state"]}], "candidates": [
             {"application": row["protocol_hint"], "basis": "port_hint"}] if row.get("protocol_hint") else []}
        for row in view.get("observations", ()) if row.get("state") != "not_observed"
    ]


def extent(view):
    rows = service_rows(view)
    scope = (view.get("assessment_state") or {}).get("coverage") or {}
    opened = [f"{row['port']}/{row['transport']}" for row in rows
              if any(s["state"] == "open" for s in row["states"])]
    industrial = [row for row in rows if row.get("classification") == "industrial"]
    verified = sorted({c["application"] for row in rows for c in row["candidates"]
                       if c["basis"] == "recorded_exchange"})
    industrial_candidates = sorted({c["application"] for row in industrial for c in row["candidates"]
                                    if c["basis"] != "recorded_exchange"})
    return rows, scope, opened, industrial_candidates, verified


def result_overview(view, target):
    state = view.get("assessment_state") or {}
    rows, scope, opened, industrial, verified = extent(view)
    outcome = view.get("status", "running")
    reason = view.get("reason") or view.get("stop_reason")
    method = scope.get("method") or view.get("mode")
    name = MODE_LABELS.get(method, label(method, "Unknown method"))
    identity = (view.get("industrial") or {}).get("fields") or {}
    siemens = (view.get("siemens") or {}).get("fields") or {}
    established = (any(row.get("value") for key, row in identity.items()
                       if key in {"manufacturer", "hardware_model", "product_family"})
                   or any((siemens.get(key) or {}).get("value") for key in ("product_family", "product_model")))
    conflicts = any(row.get("status") == "conflicting" for key, row in identity.items()
                    if key in {"manufacturer", "product_family", "hardware_model", "firmware"})
    identity_status = ("Conflicting evidence" if conflicts else "Recorded evidence" if established or view.get("device")
                       else "Unknown")
    operational = (view.get("identification") or {}).get("operational") or {}
    advisories = {
        row["identifier"] for row in operational.get("cve_records", ())
        if row.get("disposition") == "potentially_applicable"
    }
    advisories.update(row["identifier"] for row in (view.get("industrial") or {}).get("advisory_candidates", ()))
    advisories.update(row.get("id") for row in view.get("advisory_candidates", ()) if row.get("id"))
    advisories.update(row["advisory"]["identifier"] for row in (view.get("siemens") or {}).get("advisories", ())
                      if row.get("disposition") == "candidate")
    elapsed = state.get("elapsed_ms")
    duration = f"{elapsed / 1000:.2f} s" if elapsed is not None else "Unavailable"
    lab = scope.get("lab_discovery")
    if view.get("origin") == "simulated":
        coverage = "Simulated evidence"
    elif lab:
        coverage = f"{lab['attempted']}/{lab['scoped']} approved TCP ports reported"
    elif rows:
        coverage = f"{len(rows)} scoped endpoints observed"
    elif identity_status != "Unknown" or scope.get("historical_protocols"):
        coverage = "Documentary evidence only"
    elif outcome == "running":
        coverage = "In progress"
    else:
        coverage = "No scoped observations"
    if outcome == "partial" and rows:
        coverage += " · partial"
    execution = {"succeeded": "Completed", "partial": "Partial", "unavailable": "Unavailable",
                 "failed": "Failed", "cancelled": "Cancelled", "denied": "Denied"}.get(outcome, label(outcome).capitalize())
    displayed_ports = ", ".join(opened[:5]) + (f" +{len(opened) - 5}" if len(opened) > 5 else "")
    reason_line = REASONS.get(reason, label(reason).capitalize()) if reason else None
    return Section("Assessment result", tuple(filter(None, (
        f"{target or 'Saved assessment'}  ·  {name}",
        f"{execution}  ·  {duration}  ·  {coverage}",
        reason_line,
    ))), ("Observation", "Result"), (
        ("Open ports", displayed_ports or "None observed"),
        ("Industrial candidates", ", ".join(label(item) for item in industrial[:4]) or "None identified"),
        ("Verified protocols", ", ".join(label(item) for item in verified[:4]) or "None verified"),
        ("Device identity", identity_status),
        ("Advisory candidates", str(len(advisories))),
        ("Confirmed findings", f"{len(view.get('confirmed_findings') or ())} in assessed scope"),
    ))


def service_inventory(view):
    return Section("Observed service inventory", (), ("Endpoint", "Transport state", "Service / evidence", "Category"), tuple(
        (f"{row['port']}/{row['transport']}",
         ", ".join(dict.fromkeys("closed" if item["state"] == "refused" else label(item["state"])
                                 for item in row["states"])),
         ", ".join(f"{label(c['application'])} · {BASIS.get(c['basis'], label(c['basis']))}"
                   for c in row["candidates"]) or "Unknown",
         label(row["classification"]))
        for row in service_rows(view)
    ))


def activity_section(operations, *, recent=False):
    selected = operations[-4:] if recent else operations
    return Section("Recent activity" if recent else "Execution timeline", (),
                   ("Tool / operation", "Status", "Time / count", "Result"), tuple(
        (f"{row['tool']} · {row['description']}", label(row["status"]).capitalize(),
         f"{row['elapsed_ms'] / 1000:.2f}s / {row['observations']}" if row.get("elapsed_ms") is not None
         else "—" if row.get("observations") is None else f"— / {row['observations']}",
         row.get("result") or "—")
        for row in selected
    ))


def recommended_actions(view):
    rows, coverage, opened, candidates, verified = extent(view)
    if not coverage:
        return Section("Recommended actions", ("Run or open an assessment to see relevant actions.",))
    actions = []
    if not rows:
        actions.append(("Establish coverage", "No scoped endpoints were recorded.",
                        "Attach a target-bound inventory or approved monitor export."))
    elif opened:
        actions.append(("Review exposure", f"{len(opened)} open endpoints were observed.",
                        "Compare reachability with approved access rules and the expected service list."))
    if rows and not verified:
        finding = "Industrial service names are hypotheses." if candidates else "Application protocols are unverified."
        actions.append(("Verify protocols", finding, "Obtain an authorized packet capture or protocol-monitor export."))
    if coverage.get("identity_next_step"):
        actions.append(("Verify identity", "Hardware and firmware need independent evidence.",
                        "Ask the asset owner for a current engineering export."))
    if coverage.get("advisory_next_step"):
        actions.append(("Review advisories", "Applicability depends on verified identity.",
                        "Compare the confirmed product and firmware with official vendor advisories."))
    return Section("Recommended actions", (), ("Action", "Why", "What you need"), tuple(actions))
