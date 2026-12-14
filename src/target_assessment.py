"""Single-target workflow with explicit evidence source and bounded TCP observation."""
from collections.abc import Callable
from dataclasses import asdict, replace
from ipaddress import ip_address
from pathlib import Path
from datetime import UTC, datetime
import re
from time import monotonic

from .authorization import (
    AuthorizationError, authorize, authorize_tcp, scope_from_policy, valid_ports,
)
from .contracts import AssessmentRun, Asset, DecisionCode, Operation, Profile, RunEvent, RunStatus
from .persistence import atomic_write_json
from .adaptive_state import snapshot, with_evidence
from .assessment_review import coverage, reviews
from .capture_analysis import analyze_capture
from .diagnostic_export import load_diagnostic_export
from .inventory_import import load_inventory
from .lab_discovery import LAB_BUDGET_MS, LAB_CONNECTION_MS, LAB_PORTS, exact_lab_scope, isolated_namespace
from .nmap_adapter import NmapError, discover
from .managed_inventory import inbox_evidence, loopback_listeners, merge_inventory
from .monitor_acquisition import capture_passively, valid_interface
from .service_analysis import analyze_services
from .operational_advisories import correlate_cve_records, public_product_advisory
from .operational_evidence import load_operational
from .evidence_intake import IntakeError, read_selected
from .equipment_validation import compare_engineering_reference
from .industrial import Source as IndustrialSource, advisory_candidates as industrial_candidates
from .industrial import import_evidence as import_industrial, summarize as summarize_industrial, from_diagnostics
from .siemens_advisories import load_catalog as load_siemens_catalog
from .siemens_identity import Identity, from_legacy, load_identity
from .siemens_intelligence import recommend_siemens, summarize as summarize_siemens
from .research import candidate_sources, correlate, load_advisories
from .research_connectors import CVE, ResearchEngine
from .target_evidence import load_fixture, normalize, recommend
from .target_models import Recommendation, DeviceEvidence, FollowUp, Mode, Origin, PortState, ServiceObservation, TargetRequest, TargetResult
from .tcp_observer import Connector, observe_tcp
from .operation_timeline import ActivityLog


def _load_policy(path: Path) -> object:
    import yaml

    try:
        with path.open(encoding="utf-8") as policy_file:
            return yaml.safe_load(policy_file)
    except yaml.YAMLError as error:
        raise ValueError("invalid policy") from error


def assess_target(
    request: TargetRequest, *, output_dir: Path = Path("data/reports"),
    emit: Callable[[RunEvent], None] = lambda event: None,
    cancelled: Callable[[], bool] = lambda: False,
    connector: Connector | None = None,
    run_id: str | None = None,
    prior_evidence: dict | None = None,
    reviewed_evidence: Callable[[str], tuple[dict, dict | None] | None] | None = None,
    evidence_workspace: Path | None = None,
    select_checks: Callable[[tuple[ServiceObservation, ...], DeviceEvidence | None], tuple[FollowUp, ...]] | None = None,
) -> TargetResult:
    if run_id is not None and not re.fullmatch(r"[a-f0-9]{32}", run_id):
        raise ValueError("Invalid run ID.")
    run = AssessmentRun() if run_id is None else AssessmentRun(run_id=run_id)
    started_at = datetime.now(UTC).isoformat()
    authorized = False
    rows = []
    device = None
    siemens_identity = None
    identification = None
    industrial = None
    checks = ()
    activity = ActivityLog(run.run_id, emit)
    activity.record("scope", "OT Safe", "Validate scope and authorization", "running")

    def finish(status: RunStatus, reason: str | None = None) -> TargetResult:
        activity.close_open(reason or status.value)
        current = snapshot(tuple(rows), device, blocked=checks, stop_reason=reason)
        current["coverage"] = {"method": request.mode} if isinstance(request.mode, Mode) else {}
        current.update(activity.state())
        emit(RunEvent(run.run_id, status, reason, "finished", assessment_state=current))
        return TargetResult(replace(run, status=status, reason=reason), observations=tuple(rows),
                            device=device, authorized=authorized, assessment_state=current)

    emit(RunEvent(run.run_id, RunStatus.RUNNING, stage="validating", assessment_state=snapshot()))
    if cancelled():
        return finish(RunStatus.CANCELLED)
    if (
        not isinstance(request.target, str) or "%" in request.target
        or not isinstance(request.asset_id, str) or not request.asset_id.strip()
        or (not valid_ports(request.ports) and not
            (request.ports == () and not request.live and (request.managed_inventory or request.evidence_files
             or request.inventory or request.capture or request.evidence_bundle or request.industrial_evidence)))
        or type(request.live) is not bool
        or type(request.reuse_reviewed_evidence) is not bool
        or type(request.managed_inventory) is not bool
        or type(request.lab_discovery) is not bool
        or type(request.correlate_local) is not bool
        or (request.correlate_local and (not request.live or (not request.lab_discovery and len(request.ports) != 1)))
        or type(request.public_advisories) is not bool
        or (request.monitor_interface is not None and (not request.managed_inventory or not valid_interface(request.monitor_interface)))
        or (request.diagnostic_source is not None and (not (request.managed_inventory or request.correlate_local)
            or not isinstance(request.diagnostic_source, Path) or not request.diagnostic_source.is_absolute()))
        or (request.managed_inventory and (request.live or request.ports or request.fixture is not None))
        or type(request.capture_synthetic) is not bool
        or not isinstance(request.industrial_evidence, tuple) or len(request.industrial_evidence) > 8
        or not isinstance(request.inventory, tuple) or len(request.inventory) > 8
        or any(not isinstance(source, str) or len(source) > 4096 for source in request.inventory)
        or (request.industrial_catalog is not None and not (request.industrial_evidence or request.diagnostic_export or request.evidence_bundle or request.evidence_files))
        or not isinstance(request.evidence_files, tuple) or len(request.evidence_files) > 12
        or any(not isinstance(path, Path) for path in request.evidence_files)
        or type(request.evidence_simulated) is not bool
        or (request.evidence_simulated and not request.evidence_files)
        or (request.evidence_bundle is not None and request.evidence_files)
        or (request.engineering_reference is not None and not (request.evidence_files or request.evidence_bundle))
        or ((request.evidence_bundle is not None or request.evidence_files) and (request.inventory or request.industrial_evidence
            or request.fixture is not None or request.capture is not None or request.diagnostic_export is not None
            or request.identity_evidence is not None or request.siemens_evidence))
        or (request.capture_synthetic and request.capture is None)
        or (request.live and (request.fixture is not None or request.capture is not None))
        or (not request.live and not request.managed_inventory and not request.industrial_evidence and not request.inventory and not request.evidence_files and all(source is None for source in (
            request.fixture, request.capture, request.diagnostic_export, request.evidence_bundle,
        )))
    ):
        return finish(RunStatus.DENIED, "invalid_target_request")
    try:
        asset = Asset(request.asset_id, ip_address(request.target))
    except ValueError:
        return finish(RunStatus.DENIED, "invalid_target_request")
    if (
        not isinstance(request.mode, Mode)
        or any(not isinstance(check, FollowUp) for check in request.checks)
        or (request.checks and request.mode is not Mode.INTERACTIVE)
    ):
        return finish(RunStatus.DENIED, "invalid_check_selection")
    if request.lab_discovery and (
        request.mode is not Mode.LAB or not request.live or request.ports != LAB_PORTS or connector is not None
        or request.reuse_reviewed_evidence or request.public_advisories or request.inventory
        or (request.evidence_files and not request.correlate_local)
        or request.industrial_evidence or request.siemens_evidence
        or any(source is not None for source in (request.evidence_bundle, request.diagnostic_export,
                                                request.identity_evidence, request.siemens_advisories,
                                                request.advisory_catalog))
    ):
        return finish(RunStatus.DENIED, "invalid_lab_discovery_scope")
    if request.mode in {Mode.PASSIVE, Mode.LAB} and (
        request.public_advisories or (request.live and not request.lab_discovery)
    ):
        return finish(RunStatus.DENIED, "method_is_passive")
    if request.mode is Mode.LAB and not asset.address.is_loopback:
        return finish(RunStatus.DENIED, "lab_requires_loopback")
    checks = tuple(FollowUp) if request.mode in {Mode.FULL, Mode.LAB} else tuple(dict.fromkeys(request.checks))

    if (request.inline_policy is None) == (request.policy_path is None):
        return finish(RunStatus.DENIED, DecisionCode.INVALID_SCOPE)
    try:
        if request.policy_path is None:
            config = request.inline_policy
        else:
            config = _load_policy(request.policy_path)
        if not isinstance(config, dict):
            raise ValueError("invalid policy")
        scope = scope_from_policy(config)
    except ImportError:
        return finish(RunStatus.FAILED, "missing_required_dependency")
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        return finish(RunStatus.DENIED, DecisionCode.INVALID_SCOPE)
    if request.profile is not scope.profile:
        return finish(RunStatus.DENIED, "profile_mismatch")
    if request.lab_discovery and not exact_lab_scope(scope, asset):
        return finish(RunStatus.DENIED, "invalid_lab_discovery_scope")

    if request.correlate_local:
        if (request.inline_policy is None or request.approved is not True
                or scope.asset_ids != {asset.asset_id} or len(scope.networks) != 1
                or scope.networks[0].prefixlen != asset.address.max_prefixlen):
            return finish(RunStatus.DENIED, "invalid_correlation_scope")
        local_scope = replace(scope, profile=Profile.OT_ASSESSMENT, operations=frozenset({Operation.INVENTORY}),
                              tcp_endpoints=frozenset(), allow_public_tcp=False)
        if not authorize(local_scope, Operation.INVENTORY, asset).allowed:
            return finish(RunStatus.DENIED, "invalid_correlation_scope")

    budget = min(scope.timeout_ms, LAB_BUDGET_MS if request.lab_discovery else 30_000)
    connection_timeout = LAB_CONNECTION_MS if request.lab_discovery else 2000
    deadline = monotonic() + budget / 1000

    def remaining_ms() -> int:
        return max(0, int((deadline - monotonic()) * 1000))

    # Preflight the entire port set so a mixed authorized/unauthorized list
    # cannot produce a partial probe before the denial.
    if request.live:
        for port in request.ports:
            remaining = remaining_ms()
            decision = authorize_tcp(scope, asset, port, approved=request.approved,
                                     timeout_ms=min(remaining, connection_timeout), remaining_ms=remaining)
            if not decision.allowed:
                return finish(RunStatus.DENIED, decision.code)
        if request.lab_discovery and not isolated_namespace():
            activity.record("nmap", "Nmap", "Approved lab TCP discovery", "unavailable",
                            "Requires the disconnected lab.")
            return finish(RunStatus.DENIED, "lab_requires_loopback_only_namespace")
    else:
        decision = authorize(scope, Operation.INVENTORY, asset)
        if not decision.allowed:
            return finish(RunStatus.DENIED, decision.code)
        if (request.managed_inventory or request.public_advisories) and request.approved is not True:
            return finish(RunStatus.DENIED, DecisionCode.APPROVAL_REQUIRED)
        if (request.monitor_interface or request.diagnostic_source) and (
            scope.asset_ids != {asset.asset_id} or len(scope.networks) != 1
            or next(iter(scope.networks)).prefixlen != asset.address.max_prefixlen
        ):
            return finish(RunStatus.DENIED, DecisionCode.INVALID_SCOPE)

    authorized = True
    activity.record("scope", "OT Safe", "Validate scope and authorization", "completed", "Scope approved.")
    if not request.live:
        activity.record("connections", "TCP", "Active connectivity", "skipped",
                        "This scope does not authorize target connections.")
    if not request.lab_discovery:
        activity.record("nmap", "Nmap", "Lab TCP discovery", "skipped", "Isolated Lab was not selected.")
    offline_files_only = not request.live and request.fixture is None and (request.inventory or request.capture is not None or request.evidence_bundle is not None or request.evidence_files)
    observation_ports = () if offline_files_only else request.ports
    emit(RunEvent(run.run_id, RunStatus.RUNNING, stage="authorized", total=len(observation_ports),
                  assessment_state=snapshot()))
    origin = (Origin.SIMULATED if connector is not None else Origin.LIVE) if request.live else Origin.IMPORTED
    discovery = None
    status, reason = RunStatus.SUCCEEDED, None
    if request.lab_discovery:
        emit(RunEvent(run.run_id, RunStatus.RUNNING, stage="nmap_running"))
        try:
            discovery, states = discover(scope, asset, approved=request.approved,
                                         remaining_ms=remaining_ms(), cancelled=cancelled,
                                         started=lambda: activity.record("nmap", "Nmap", "Approved lab TCP discovery", "running"))
        except NmapError as error:
            outcome = {RunStatus.CANCELLED: "skipped", RunStatus.DENIED: "skipped",
                       RunStatus.UNAVAILABLE: "unavailable"}.get(error.status, "failed")
            activity.record("nmap", "Nmap", "Approved lab TCP discovery", outcome, str(error).replace("_", " "))
            if error.status in {RunStatus.CANCELLED, RunStatus.DENIED, RunStatus.UNAVAILABLE}:
                return finish(error.status, str(error))
            status, reason = error.status, str(error)
        else:
            candidates = {row["port"]: row["application"] for row in discovery["endpoints"] if row["state"] == "open"}
            rows.extend(ServiceObservation(port, states[port], Origin.LIVE, candidates.get(port))
                        for port in observation_ports if port in states)
            activity.record("nmap", "Nmap", "Approved lab TCP discovery", "completed",
                            f"{len(rows)} of {len(observation_ports)} approved ports reported.", len(rows))
            if len(rows) != len(observation_ports):
                status, reason = RunStatus.PARTIAL, "nmap_ports_not_reported"
            emit(RunEvent(run.run_id, RunStatus.RUNNING, stage="observation", completed=len(rows),
                          total=len(observation_ports), assessment_state=snapshot(tuple(rows), device)))
    def record_tcp(port, remaining):
        tool = "TCP socket" if connector is None else "Supplied connector"
        operation = f"Connect to TCP/{port}"
        activity.record(f"tcp-{port}", tool, operation, "running")
        try:
            state = observe_tcp(scope, asset, port, approved=request.approved,
                                timeout_ms=min(remaining, connection_timeout), remaining_ms=remaining,
                                connector=connector)
        except AuthorizationError as error:
            activity.record(f"tcp-{port}", tool, operation, "skipped", str(error.decision.code).replace("_", " "))
            raise
        activity.record(f"tcp-{port}", tool, operation, "failed" if state is PortState.ERROR else "completed",
                        state.value.replace("_", " "), 1)
        return state

    if request.correlate_local and not request.lab_discovery:
        if cancelled():
            return finish(RunStatus.CANCELLED, "operator_cancelled")
        remaining = remaining_ms()
        if not remaining:
            return finish(RunStatus.PARTIAL, "budget_exhausted")
        port, = observation_ports
        try:
            rows.append(normalize(port, record_tcp(port, remaining), origin))
        except AuthorizationError as error:
            return finish(RunStatus.DENIED, error.decision.code)
        emit(RunEvent(run.run_id, RunStatus.RUNNING, stage="observation", completed=1, total=1,
                      assessment_state=snapshot(tuple(rows))))

    fixture_states, device = {}, None
    earlier_inventory = None
    activity.record("evidence", "OT Safe", "Review approved local evidence", "running")
    try:
        if request.fixture is not None:
            origin, fixture_states, device = load_fixture(request.fixture, asset)
        if request.identity_evidence is not None:
            identity_origin, supplied_ports, imported_device = load_fixture(request.identity_evidence, asset)
            if identity_origin is not Origin.IMPORTED or supplied_ports or imported_device is None:
                raise ValueError("identity import must contain imported device evidence only")
            if device is not None and device != imported_device:
                raise ValueError("conflicting device evidence")
            device = imported_device
        if len(request.siemens_evidence) > 8:
            raise ValueError("too many Siemens evidence sources")
        capture = analyze_capture(request.capture, asset.address, synthetic=request.capture_synthetic) if request.capture is not None else None
        diagnostics = load_diagnostic_export(request.diagnostic_export, asset) if request.diagnostic_export else ()
        operational = None
        managed = None
        if request.evidence_bundle:
            operational = load_operational(request.evidence_bundle, asset.address)
        elif request.evidence_files:
            operational = read_selected(request.evidence_files, asset.address, simulated=request.evidence_simulated,
                                        cancelled=cancelled, activity=activity)
        elif (request.managed_inventory or request.correlate_local) and not (request.inventory or request.capture or diagnostics or request.industrial_evidence
                                                or request.identity_evidence or request.siemens_evidence):
            receipt = None
            if request.monitor_interface and not cancelled():
                def monitor_ready():
                    activity.record("capture", "tcpdump", "Capture visible target traffic", "running")
                    emit(RunEvent(run.run_id, RunStatus.RUNNING, stage="monitor_ready"))

                receipt = capture_passively(asset.address, request.monitor_interface, cancelled=cancelled,
                                            ready=monitor_ready)
            operational, managed = (inbox_evidence(evidence_workspace, asset.address, cancelled=cancelled,
                                                  acquired=receipt.data if receipt else b"", diagnostic=request.diagnostic_source,
                                                  activity=activity, wait_for_monitor=not request.correlate_local)
                                    if evidence_workspace else (None, {"inbox": "unavailable"}))
            if receipt:
                capture_status = {
                    "collector_unavailable": "unavailable", "permission_denied": "unavailable",
                    "invalid_interface": "unavailable", "observed": "completed", "no_visible_packets": "completed",
                    "packet_limit_reached": "completed", "cancelled": "skipped",
                }.get(receipt.status, "failed")
                capture_data = operational.data if operational else {}
                references = {row["reference"] for row in capture_data.get("sources", ())
                              if row.get("adapter") == "managed_passive_interface"}
                captured = sum(item["scoped_packets"] for item in capture_data.get("captures", ())
                               if item["reference"] in references)
                activity.record("capture", "tcpdump", "Capture visible target traffic", capture_status,
                                receipt.status.replace("_", " "), captured)
            elif request.managed_inventory and (not request.monitor_interface or cancelled()):
                activity.record("capture", "tcpdump", "Capture visible target traffic", "skipped",
                                "Stopped before capture." if cancelled() else "No approved monitoring interface.")
            if receipt:
                decoded = operational and any(row.get("adapter") == "managed_passive_interface"
                                              for row in operational.data["sources"])
                managed["managed_capture"] = "capture_not_decoded" if receipt.data and not decoded else receipt.status
                if receipt.dropped:
                    managed["capture_dropped_packets"] = receipt.dropped
            elif request.managed_inventory and not request.monitor_interface:
                managed["managed_capture"] = "no_approved_interface"
            if request.diagnostic_source:
                found = operational and any(row.get("adapter") == "registered_engineering_export"
                                            for row in operational.data["sources"])
                managed["registered_diagnostic"] = "processed" if found else "unavailable"
        if operational and request.engineering_reference:
            operational.data["equipment_validation"] = compare_engineering_reference(
                request.engineering_reference, asset.address, operational
            )
        inventory = operational.inventory if operational else (
            load_inventory(request.inventory, asset.address) if request.inventory else None
        )
        generic_records = tuple(record for path in request.industrial_evidence
                                for record in import_industrial(path, str(asset.address))) + from_diagnostics(diagnostics)
        if generic_records or operational:
            identity = operational.identity if operational else summarize_industrial(generic_records)
            candidates = industrial_candidates(request.industrial_catalog, identity) if request.industrial_catalog else ()
            industrial = {"fields": identity, "advisory_candidates": [asdict(candidate) for candidate in candidates]}
        if operational:
            if managed is None:
                operational.data["cve_records"] = correlate_cve_records(operational.advisory_inputs, operational.identity)
            else:
                accepted = {}
                for document in operational.advisory_inputs:
                    try:
                        record, = correlate_cve_records((document,), operational.identity)
                    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
                        managed["rejected_files"] = managed.get("rejected_files", 0) + 1
                        managed["inbox"] = "partial"
                        continue
                    accepted.setdefault(record["identifier"], record)
                operational.data["cve_records"] = list(accepted.values())
        if capture is not None or diagnostics or inventory or operational:
            identification = {
                "capture": asdict(capture) if capture is not None else None,
                "diagnostic_export": {"format": "opc_ua_nodeset2_di", "supported_fields": len(diagnostics),
                                      "status": "simulated" if diagnostics[0].origin is Origin.SIMULATED else "imported_unverified"} if diagnostics else None,
                "remote_identity": "unsupported",
                **({"inventory": inventory} if inventory is not None else {}),
                **({"operational": operational.data} if operational else {}),
            }
        if (reviewed_evidence and request.reuse_reviewed_evidence and request.mode is not Mode.QUICK
                and device is None and not request.siemens_evidence and request.fixture is None):
            archived = reviewed_evidence(str(asset.address))
            if archived is not None and identification is None and industrial is None:
                identification, industrial = archived
                inventory = identification.get("inventory")
            elif archived and request.mode is Mode.FULL:
                previous = archived[0]
                services = analyze_services((), previous)
                if services:
                    earlier_inventory = {"session": previous["reused_from"]["session"], "services": services}
        if not request.live and request.fixture is None and not request.managed_inventory:
            sources = ({capture.origin} if capture is not None else set()) | {row.origin for row in diagnostics}
            if industrial is not None:
                sources.update(Origin.SIMULATED if record.source is IndustrialSource.SIMULATED else Origin.IMPORTED
                               for record in generic_records)
            if inventory is not None:
                sources.update(Origin(item["origin"]) for item in inventory["sources"] if item["matched_target"])
            if request.identity_evidence is not None:
                sources.add(Origin.IMPORTED)
            if operational:
                sources.update(operational.origins)
            if sources == {Origin.SIMULATED}:
                origin = Origin.SIMULATED
        if request.managed_inventory:
            if cancelled():
                listeners, local_status = None, "cancelled"
            elif request.mode is Mode.LAB:
                listeners, local_status = None, "excluded_in_lab"
            elif managed and ("monitor" in managed or managed.get("managed_capture") in
                              {"observed", "packet_limit_reached", "capture_not_decoded"}):
                listeners, local_status = None, "monitor_scope"
            else:
                listeners, local_status = loopback_listeners(asset.address)
            inventory = merge_inventory(inventory, listeners)
            identification = {**(identification or {"capture": None, "diagnostic_export": None, "remote_identity": "unsupported"}),
                              "managed_inventory": {**(managed or {"inbox": "explicit_evidence"}), "local_listeners": local_status},
                              **({"inventory": inventory} if inventory is not None else {})}
        if discovery is not None:
            inventory = merge_inventory(inventory, discovery)
            identification = {**(identification or {"capture": None, "diagnostic_export": None,
                                                     "remote_identity": "unsupported"}), "inventory": inventory}
        legacy_fields = from_legacy(device)
        if legacy_fields or request.siemens_evidence or request.siemens_advisories or diagnostics:
            imported = tuple(
                observation for index, path in enumerate(request.siemens_evidence, 1)
                for observation in load_identity(path, asset, index)
            )
            siemens_identity = Identity(legacy_fields + imported + diagnostics)
        siemens_catalog = load_siemens_catalog(request.siemens_advisories) if request.siemens_advisories else ()
        catalog = load_advisories(request.advisory_catalog) if (
            FollowUp.FIRMWARE_ADVISORIES in checks or (request.mode is Mode.INTERACTIVE and select_checks is not None)
        ) else ()
    except IntakeError as error:
        return finish(RunStatus.CANCELLED, "operator_cancelled") if cancelled() else finish(RunStatus.FAILED, str(error))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return finish(RunStatus.FAILED, "invalid_evidence_input")

    sourced = (identification or {}).get("operational") or {}
    evidence_count = max(len(sourced.get("sources", ())), len((inventory or {}).get("sources", ())))
    if discovery and not sourced:
        evidence_count -= len(discovery["sources"])
    if request.fixture or request.capture or diagnostics or request.identity_evidence or request.industrial_evidence or request.siemens_evidence:
        evidence_count = max(evidence_count, 1)
    activity.record("evidence", "OT Safe", "Review approved local evidence",
                    "completed" if evidence_count else "skipped",
                    "Scoped sources available." if evidence_count else "No eligible local evidence sources.", evidence_count)
    interim_siemens = summarize_siemens(siemens_identity, (), evaluate_advisories=False) if siemens_identity else None
    if identification is not None or industrial is not None:
        emit(RunEvent(run.run_id, RunStatus.RUNNING, stage="evidence_imported",
                      assessment_state=with_evidence(snapshot((), device), identification=identification,
                                                     industrial=industrial, siemens=interim_siemens)))
    industrial_only = industrial is not None and not request.live and all(
        item is None for item in (request.fixture, request.capture, request.diagnostic_export)
    )
    for port in (() if request.lab_discovery or request.correlate_local else observation_ports):
        if cancelled():
            status, reason = RunStatus.CANCELLED, "operator_cancelled"
            break
        remaining = remaining_ms()
        if not remaining:
            status, reason = RunStatus.PARTIAL, "budget_exhausted"
            break
        if request.live:
            try:
                state = record_tcp(port, remaining)
            except AuthorizationError as error:
                if not rows:
                    return finish(RunStatus.DENIED, error.decision.code)
                status, reason = RunStatus.PARTIAL, error.decision.code
                break
        else:
            state = fixture_states.get(port, PortState.NOT_OBSERVED)
        rows.append(normalize(port, state, origin))
        state_view = with_evidence(snapshot(tuple(rows), device), identification=identification,
                                   industrial=industrial, siemens=interim_siemens)
        emit(RunEvent(run.run_id, RunStatus.RUNNING, stage="observation",
                      completed=len(rows), total=len(observation_ports), assessment_state=state_view))
    observations = tuple(rows)
    if cancelled():
        status, reason = RunStatus.CANCELLED, "operator_cancelled"
    elif request.managed_inventory and not (inventory and inventory["endpoints"]) and not (
        (identification or {}).get("capture") or ((identification or {}).get("operational") or {}).get("captures")
        or any(field.get("value") for field in (industrial or {}).get("fields", {}).values())
    ):
        status, reason = RunStatus.UNAVAILABLE, "no_scoped_observations"
    elif status is RunStatus.SUCCEEDED and observation_ports and not request.correlate_local and not remaining_ms():
        status, reason = RunStatus.PARTIAL, "budget_exhausted"
    elif status is RunStatus.SUCCEEDED and not industrial_only and any(row.state in {
        PortState.TIMED_OUT, PortState.UNREACHABLE, PortState.ERROR, PortState.NOT_OBSERVED, PortState.FILTERED,
    } for row in rows):
        status, reason = RunStatus.PARTIAL, "inconclusive_observations"

    rejected = ()
    if request.mode is Mode.INTERACTIVE and not checks and select_checks is not None and status in {
        RunStatus.SUCCEEDED, RunStatus.PARTIAL,
    }:
        selected = select_checks(observations, device)
        if any(not isinstance(check, FollowUp) for check in selected):
            return finish(RunStatus.DENIED, "invalid_check_selection")
        checks = tuple(dict.fromkeys(selected))
        rejected = tuple(check for check in FollowUp if check not in checks)
    available = status is not RunStatus.CANCELLED
    advisory_ready = available and device is not None and device.family is not None and device.firmware is not None
    completed = tuple(check for check in checks if check is FollowUp.FIRMWARE_ADVISORIES and advisory_ready)
    blocked = tuple(check for check in checks if check not in completed)
    siemens_selected = FollowUp.FIRMWARE_ADVISORIES in checks and available and request.siemens_advisories is not None
    siemens = summarize_siemens(siemens_identity, siemens_catalog, evaluate_advisories=siemens_selected) if (
        siemens_identity is not None
    ) else None
    if request.siemens_evidence or request.siemens_advisories or request.diagnostic_export:
        # Keep legacy exact-version candidates from masking richer conflicts.
        completed = (FollowUp.FIRMWARE_ADVISORIES,) if siemens and siemens["advisories"] else ()
        blocked = tuple(check for check in checks if check not in completed)
        advisory_ids = ()
    else:
        advisory_ids = correlate(device, catalog) if completed else ()
    official_records = ((identification or {}).get("operational") or {}).get("cve_records", ())
    research = None
    if evidence_workspace and available and (request.managed_inventory or request.correlate_local or request.public_advisories):
        imported = sorted({row["identifier"] for row in official_records
                           if row["disposition"] == "potentially_applicable" and CVE.fullmatch(row["identifier"])})
        recognized = public_product_advisory((industrial or {}).get("fields", {}))
        identifier = recognized or (imported[0] if imported else None)
        if identifier and not cancelled():
            activity.record("advisories", "OT Safe", "Review the official advisory record", "running")
            try:
                availability, document = ResearchEngine(evidence_workspace / "research-cache").cve_document(
                    identifier, online=request.public_advisories)
                research = {"identifier": identifier, "availability": "cached_reference_only"
                            if availability == "cached" and document is None else availability}
                if document and availability in {"online", "cached"}:
                    updated, = correlate_cve_records((document,), industrial["fields"])
                    if updated["identifier"] != identifier:
                        raise ValueError("Unexpected public advisory identifier.")
                    official_records = [row for row in official_records if row["identifier"] != identifier]
                    official_records.append({**updated, "comparison_origin": "official_public_record"})
                    identification.setdefault("operational", {})["cve_records"] = official_records
                    research["compared"] = True
            except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
                research = {"identifier": identifier, "availability": "unavailable"}
        else:
            research = {"availability": "no_product_matched_identifier"}
    offline_reviews = reviews(checks if available else (), completed, official_records, industrial, siemens,
                              catalog_supplied=request.industrial_catalog is not None)
    for row in offline_reviews:
        activity.record(str(row["check"]), "OT Safe", str(row["check"]).replace("_", " ").capitalize(),
                        "completed" if row["status"] == "reviewed" else "skipped", row["detail"],
                        len(row["references"]))
    if available:
        completed = tuple(row["check"] for row in offline_reviews if row["status"] == "reviewed")
        blocked = tuple(check for check in checks if check not in completed)
    recommendations = recommend(observations, device, advisory_ids, checks if available else ())
    if industrial_only:
        recommendations = (Recommendation(
            "verify_industrial_provenance",
            "Review the source, collection conditions and any conflicting observations before relying on identity.",
            ("authorized offline evidence",), "defensive_recommendation",
            expected_impact="local review only; no target traffic",
        ),)
    if request.lab_discovery and inventory is not None:
        recommendations += (Recommendation(
            "review_lab_service_exposure",
            "Compare reached ports with the approved lab service list. Use passive traffic evidence to establish "
            "the applications behind the port hypotheses and investigate unidentified services.",
            ("authorized lab service list or approved traffic evidence",), "defensive_recommendation",
            expected_impact="local review and planning only",
        ),)
    elif inventory is not None:
        recommendations += (Recommendation(
            "review_imported_inventory",
            "Review the original capture or inventory records before relying on application labels and endpoint roles.",
            ("authorized offline evidence",), "defensive_recommendation",
            expected_impact="local review only; no target traffic",
        ),)
    if request.live and asset.address.is_global and any(row.state is PortState.OPEN and row.origin is Origin.LIVE
                                                        for row in observations):
        recommendations += (Recommendation(
            "review_public_access_boundary",
            "A TCP handshake reached the scoped public port. Review whether the service should be reachable "
            "from this vantage point and use an approved VPN, firewall or dedicated management network where appropriate.",
            ("authorized network change control",), "defensive_recommendation",
            expected_impact="local review and planning only",
        ),)
    if operational:
        recommendations += (Recommendation(
            "review_operational_exposure",
            "Compare historical exposure with the current authorized connectivity observation, if present. "
            "Review whether each exposed management service is needed and restrict access at the appropriate network boundary.",
            ("current engineering inventory", "approved change control"), "defensive_recommendation",
            expected_impact="local review and planning only",
        ),)
        identity = operational.identity
        identity_checks = ("manufacturer", "product_family", "hardware_model", "firmware", "security_configuration")
        missing = [field.replace("_", " ") for field in identity_checks
                   if identity[field]["status"] in {"unknown", "conflicting"}
                   or identity[field]["quality"] in {"stale", "undated"}]
        if missing:
            recommendations += (Recommendation(
                "collect_engineering_identity",
                "Obtain or refresh an authorized engineering export for " + ", ".join(missing)
                + ". Compare it as a separate reference before deciding advisory applicability.",
                ("official engineering diagnostics or approved inventory export",),
                "defensive_recommendation", expected_impact="local review and planning only",
            ),)
        if operational.data["cve_records"]:
            recommendations += (Recommendation(
                "review_official_advisories",
                "Verify the current official advisory against the as-built model, series and firmware before planning a change.",
                ("official advisory", "independent engineering diagnostic"),
                "defensive_recommendation", expected_impact="local applicability review only",
            ),)
    if industrial is not None and industrial["advisory_candidates"]:
        recommendations += (Recommendation(
            "review_industrial_applicability",
            "Compare the recorded product and firmware with the cited vendor ranges before applying remediation.",
            ("independent device evidence", "current vendor advisory"), "defensive_recommendation",
            expected_impact="local review only; no target traffic",
        ),)
    if siemens is not None:
        recommendations = tuple(row for row in recommendations if row.code not in {
            "verify_identity", "verify_firmware", "review_configuration",
        })
        recommendations += recommend_siemens(
            siemens, open_ports=tuple(row.port for row in observations if row.state is PortState.OPEN),
            configuration_selected=available and FollowUp.CONFIGURATION_REVIEW in checks,
        )
    if capture is not None:
        known = any(flow.confidence == "observed" for flow in capture.flows)
        recommendations += (Recommendation(
            "review_capture_provenance",
            ("The capture contains bounded structural protocol evidence." if known else
             "The capture supplies transport metadata but no structurally confirmed service.")
            + " Independently confirm the acquisition source and device identity.",
            ("operator-approved capture and matched target scope",),
            "observed" if known else "missing_information", "offline_import_only",
            ("capture acquisition notes", "authorized diagnostic export",),
            operator_approval="approved local evidence import; no active operation",
            expected_impact="local file processing only; no traffic",
        ),)
    current = with_evidence(
        snapshot(observations, device, selected=checks if request.mode is Mode.INTERACTIVE else (),
                 completed=completed, blocked=blocked, rejected=rejected, stop_reason=reason, advisories=advisory_ids),
        identification=identification, industrial=industrial, siemens=siemens,
    )
    current["coverage"] = coverage(observations, identification, industrial, history=prior_evidence)
    current["coverage"]["method"] = request.mode
    services = current["coverage"]["services"]
    modules = sorted({module["name"] for service in services for module in service["modules"]})
    if services:
        activity.record("correlation", "OT Safe", "Correlate scoped inventory", "completed",
                        f"{len(modules)} evidence review module(s).", len(services))
    if earlier_inventory:
        current["coverage"]["earlier_inventory"] = earlier_inventory
    if request.lab_discovery:
        opened = sum(row.state is PortState.OPEN for row in observations)
        refused = sum(row.state is PortState.REFUSED for row in observations)
        current["coverage"]["lab_discovery"] = {
            "attempted": len(observations), "scoped": len(observation_ports), "open": opened, "refused": refused,
            "tool": "Nmap", "tool_version": discovery["sources"][0].get("tool_version") if discovery else None,
            "inconclusive": len(observations) - opened - refused,
        }
        current["coverage"]["lab_limit"] = (
            "Lab discovery covers only the approved TCP port list. Service names are port hypotheses. "
            "Application protocol, UDP and ports outside the list were not tested."
        )
    if research:
        current["coverage"]["public_research"] = research
    current["reviews"] = offline_reviews
    if research:
        availability = research["availability"]
        outcome = ("completed" if research.get("compared") else "unavailable" if availability == "unavailable" else "skipped")
        tool = "CVE Services" if availability == "online" else "OT Safe"
        activity.record("advisories", tool, "Public advisory correlation", outcome,
                        availability.replace("_", " "), int(bool(research.get("compared"))))
    current.update(activity.state())
    path = output_dir / f"target_assessment_{run.run_id}.json"
    try:
        atomic_write_json(path, {
            "schema_version": 1,
            "assessment_kind": "single_target",
            "run_id": run.run_id,
            "status": status,
            "stop_reason": reason,
            "target_ref": "asset-1",
            "started_at": started_at,
            "updated_at": datetime.now(UTC).isoformat(),
            "scope": {"requested_ports": list(observation_ports), "profile": request.profile,
                      "observation_budget_ms": budget, "lab_discovery": request.lab_discovery},
            "profile": request.profile,
            "mode": request.mode,
            "origin": origin,
            "connectivity": (
                "tcp_reachable" if any(row.state is PortState.OPEN for row in observations)
                else "connection_refused" if any(row.state is PortState.REFUSED for row in observations)
                else "inconclusive"
            ) if origin is Origin.LIVE else "not_live_tested",
            "ports_requested": len(observation_ports),
            "observations": [
                asdict(row) | {"protocol_hint_confidence": "hypothesis" if row.protocol_hint else None}
                for row in observations
            ],
            "device": asdict(device) | {"confidence": "declared"} if device else None,
            "advisory_candidates": [
                {"id": item, "confidence": "hypothesis", "synthetic": item.startswith("LAB-"),
                 "catalog_sources": candidate_sources(device, catalog, item)}
                for item in advisory_ids
            ],
            "confirmed_findings": [],
            "capabilities": {
                "tcp_connect": ("mocked" if connector is not None else "authorized") if request.live else "not_requested",
                "protocol_detection": ("port_hints_only" if request.lab_discovery and not operational else
                                       "imported_decoder_labels" if inventory is not None else
                                       "bounded_capture_structures" if operational and operational.data["captures"] else
                                       "port_hints_only"),
                "active_ot_identification": "unavailable",
                "application_protocol_checks": "unavailable",
                "offline_advisory_matching": "completed" if FollowUp.FIRMWARE_ADVISORIES in completed else (
                    "blocked" if FollowUp.FIRMWARE_ADVISORIES in blocked else "not_requested"
                ),
            },
            "checks": [check.value for check in checks],
            "assessment_state": current,
            "siemens": siemens,
            "identification": identification,
            **({"industrial": industrial} if industrial is not None else {}),
            "recommendations": [asdict(item) for item in recommendations],
            "limitations": [
                "Live observations use TCP handshakes only; no service or device is authenticated.",
                "Protocol and advisory candidates require independent verification.",
                "Active industrial operations and invasive testing are unavailable.",
            ],
        })
    except OSError:
        return finish(RunStatus.FAILED, "report_write_failed")
    emit(RunEvent(run.run_id, status, reason, "finished", assessment_state=current))
    return TargetResult(replace(run, status=status, reason=reason, report_path=path),
                        origin, observations, device, advisory_ids, recommendations, authorized=authorized,
                        assessment_state=current, siemens=siemens, identification=identification, industrial=industrial)
