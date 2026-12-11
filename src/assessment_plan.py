"""Describe exact assessment scope before granting one-time approval."""
from dataclasses import dataclass, replace
from ipaddress import ip_address
from pathlib import Path
from stat import S_ISREG
from uuid import uuid4

from .authorization import scope_from_policy, valid_ports
from .assessment_review import MODE_DESCRIPTIONS
from .diagnostics import LAB_GUIDANCE, lab_discovery_status
from .managed_inventory import MONITOR_WINDOW, inbox_readiness, loopback_listeners
from .lab_discovery import LAB_BUDGET_MS, LAB_CONNECTION_MS, LAB_PORTS
from .monitor_acquisition import CAPTURE_SECONDS, PACKET_LIMIT, capture_permission, installed_collector
from socket import if_nameindex
from .operator_config import AcquisitionSource, ConfigError, RegisteredTarget, validate_target
from .target_models import FollowUp, Mode, TargetRequest


@dataclass(frozen=True)
class AssessmentPlan:
    request: TargetRequest
    public: bool
    summary: dict

    def authorize(self, confirmed: bool) -> TargetRequest:
        if confirmed is not True:
            raise ConfigError("Authorization is required. Review the scope and explicitly approve this run.")
        if not self.summary["ready"]:
            raise ConfigError(self.summary.get("coverage_preview") or self.summary.get("lab_guidance")
                              or "No supported acquisition is available.")
        return replace(self.request, approved=True)


def local_file_available(path):
    try:
        info = Path(path).expanduser().lstat()
        return S_ISREG(info.st_mode) and info.st_size > 0
    except (OSError, ValueError):
        return False


def propose(ip: str, mode: Mode, *, port: int | None = None, allow_public: bool | None = False,
            checks: tuple[FollowUp, ...] = (), offline: bool = False, name: str | None = None,
            reuse_reviewed: bool = True, public_advisories: bool = False,
            sources: dict[str, AcquisitionSource] | None = None, workspace: Path | None = None,
            selected_evidence: bool = False, reviewed_evidence=None) -> AssessmentPlan:
    if not isinstance(ip, str) or "%" in ip:
        raise ConfigError("Enter one literal IPv4 or IPv6 address.")
    try:
        address = str(ip_address(ip))
    except ValueError as error:
        raise ConfigError("Enter one literal IPv4 or IPv6 address.") from error
    parsed = ip_address(address)
    if offline and public_advisories:
        raise ConfigError("Disable offline-only mode to approve a public advisory lookup.")
    if mode is Mode.PASSIVE and (port is not None or public_advisories):
        raise ConfigError("This method uses passive evidence and local review. Select Quick or Full for active TCP or online research.")
    if mode is Mode.LAB and (port is not None or public_advisories):
        raise ConfigError("Isolated Lab uses a fixed TCP port list and local review.")
    if mode is Mode.LAB and not parsed.is_loopback:
        raise ConfigError("Isolated Lab assessments require an exact loopback IP.")
    lab_discovery = mode is Mode.LAB and not offline
    if lab_discovery and allow_public:
        raise ConfigError("Isolated Lab assessments cannot opt in to public connectivity.")
    ports = LAB_PORTS if lab_discovery else (port,) if port is not None else ()
    active = bool(ports) and not offline
    managed = not active and not offline
    budget = LAB_BUDGET_MS if lab_discovery else 3000
    connection_timeout = LAB_CONNECTION_MS if lab_discovery else 2000
    public = active and parsed.is_global and not parsed.is_multicast
    if port is not None and not valid_ports((port,)):
        raise ConfigError("Enter a valid TCP port.")
    if allow_public is None:
        # The terminal presents the appropriate approval wording in the scope review.
        allow_public = public
    name = name if name is not None else "target-" + uuid4().hex[:16]
    profile = RegisteredTarget(address, ports, authorized_live=active, timeout_ms=budget,
                               allow_public=allow_public and active)
    try:
        target = validate_target(name, profile) if active else profile
        request = target.request(name, Path("."), mode, checks)
        scope_from_policy(request.inline_policy)
    except ConfigError as error:
        raise ConfigError("Scope is not eligible. Use a valid TCP port and explicitly opt in for a public IP.") from error
    source = (sources or {}).get(address) if (managed or active) and reuse_reviewed else None
    correlate_local = active and workspace is not None
    if correlate_local:
        request = replace(request, correlate_local=True)
    interface = ((source.interface if source and source.interface else "lo" if reuse_reviewed and parsed.is_loopback else None)
                 if managed else None)
    diagnostic = Path(source.diagnostic) if source and source.diagnostic and (managed or correlate_local) else None
    if diagnostic and not local_file_available(diagnostic):
        diagnostic = None
    reuse_reviewed = reuse_reviewed and mode is not Mode.QUICK and not offline and not lab_discovery
    request = replace(request, approved=False, reuse_reviewed_evidence=reuse_reviewed, managed_inventory=managed,
                      public_advisories=public_advisories, monitor_interface=interface, diagnostic_source=diagnostic,
                      lab_discovery=lab_discovery)
    summary = {
        "target": address,
        "mode": mode.value,
        "mode_scope": "Analyze supplied Lab evidence locally." if mode is Mode.LAB and offline else MODE_DESCRIPTIONS[mode],
        "tcp_ports": list(ports) if active else [],
        "operation": ("Active TCP connectivity · one connection attempt, no application payload or retries." if active else
                      f"Passive inventory · exact-IP evidence, approved monitor receipts (up to {MONITOR_WINDOW} seconds), "
                      "or local loopback listeners." if managed else
                      "Analyze locally supplied evidence without creating a network connection."),
        "run_budget_ms": budget,
        "connection_timeout_ms": connection_timeout if active else None,
        "follow_up": ("One official CVE record lookup for recognized product evidence, using only the public CVE identifier."
                      if public_advisories else "Offline recommendations only; no active industrial identification."),
        "public_opt_in": public,
        "reuse_reviewed_evidence": reuse_reviewed,
        "approval": "one run only",
        "ready": True,
        "correlate_local": correlate_local,
    }
    if lab_discovery:
        summary["operation"] = "Managed Nmap TCP connect discovery in a disconnected lab. No application payload."
        summary["lab_readiness"] = lab_discovery_status()
        summary["lab_guidance"] = LAB_GUIDANCE[summary["lab_readiness"]]
        summary["ready"] = summary["lab_readiness"] == "available"
    if interface:
        summary["monitor_interface"] = interface
        summary["operation"] = f"Passive capture on {interface} · {CAPTURE_SECONDS} seconds, up to {PACKET_LIMIT} packets, exact IP only."
    if managed:
        inbox, monitor = inbox_readiness(workspace, address)
        try:
            interface_present = bool(interface and interface in {name for _, name in if_nameindex()})
        except OSError:
            interface_present = False
        collector = installed_collector() if interface_present else None
        permission = capture_permission(collector) if collector else None
        capture = (
            "No approved capture interface." if not interface else
            "Approved capture interface is unavailable on this host." if not interface_present else
            "Managed capture needs system tcpdump." if not collector else
            "Managed capture requires permission to open a packet capture socket." if permission is False else
            "Managed capture can receive visible target traffic."
        )
        if selected_evidence:
            capture = "Review the selected local evidence."
        listeners, _ = loopback_listeners(parsed) if parsed.is_loopback else (None, None)
        saved = bool(reuse_reviewed and reviewed_evidence and reviewed_evidence(address))
        ready = bool(selected_evidence or inbox or monitor or (listeners or {}).get("endpoints") or diagnostic
                     or saved or (collector and permission is not False))
        summary["ready"] = ready
        summary["acquisition"] = {
            "approved_files_present": inbox,
            "monitor_source_configured": monitor,
            "capture": capture,
            "check_saved_evidence": reuse_reviewed,
            "saved_evidence_available": saved,
            "current_acquisition_available": ready,
        }
        summary["coverage_preview"] = (
            f"{capture} " + ("Approved files available. " if inbox else "")
            + ("An approved monitoring source can supply receipts. " if monitor else "")
            + ("Covered observations depend on eligible evidence. " if ready else
               "No current acquisition source is ready. Assessment unavailable. ")
            + ("Eligible saved evidence is available. " if saved else "")
            + ("Attach evidence or choose one exact TCP port for connectivity." if not ready and mode is not Mode.PASSIVE else "")
        ).strip()
    if offline:
        summary["ready"] = bool(selected_evidence)
        if not summary["ready"]:
            summary["coverage_preview"] = "Select readable local evidence before starting."
    if diagnostic:
        summary["diagnostic_source"] = True
        summary["operation"] += " Read the registered local diagnostic export."
    return AssessmentPlan(request, public, summary)


def describe(plan: AssessmentPlan) -> str:
    scope = plan.summary
    correlate = (" Approved exact-IP local evidence may be correlated." if scope.get("correlate_local") else "")
    if not plan.request.live:
        return (f"{scope['target']} · {scope['mode']}\n{scope['operation']}\n"
                f"{scope.get('coverage_preview') or scope['mode_scope']}\n"
                f"{scope['follow_up']} Approval applies only to this run.")
    if plan.request.lab_discovery:
        ports = ", ".join(map(str, scope["tcp_ports"]))
        return (f"{scope['target']} · Isolated Lab\n{scope['operation']}\n"
                f"TCP ports: {ports}\n{scope['lab_guidance']}\n"
                f"Limits: {scope['connection_timeout_ms']} ms per port, {scope['run_budget_ms']} ms total. "
                f"Approval applies only to this run.{correlate}")
    reuse = " Eligible saved evidence will be checked." if scope.get("reuse_reviewed_evidence") else ""
    return (f"{scope['target']} · {scope['mode']} · TCP/{scope['tcp_ports'][0]}"
            f"{' · public opt-in' if plan.public else ''}\n"
            f"{scope['operation']}\n"
            "Limits: 2 seconds per connection, 3 seconds total.\n"
            f"{scope['mode_scope']}\n{scope['follow_up']}{reuse} Approval applies only to this run.{correlate}")
