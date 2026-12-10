"""A first-run plan describes one bounded TCP handshake and grants no authority."""
from dataclasses import dataclass, replace
from ipaddress import ip_address
from pathlib import Path
from uuid import uuid4

from .authorization import scope_from_policy, valid_ports
from .assessment_review import MODE_DESCRIPTIONS
from .managed_inventory import MONITOR_WINDOW
from .monitor_acquisition import CAPTURE_SECONDS, PACKET_LIMIT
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
        return replace(self.request, approved=True)


def propose(ip: str, mode: Mode, *, port: int | None = None, allow_public: bool | None = False,
            checks: tuple[FollowUp, ...] = (), offline: bool = False, name: str | None = None,
            reuse_reviewed: bool = True, public_advisories: bool = False,
            sources: dict[str, AcquisitionSource] | None = None) -> AssessmentPlan:
    if not isinstance(ip, str) or "%" in ip:
        raise ConfigError("Enter one literal IPv4 or IPv6 address.")
    try:
        address = str(ip_address(ip))
    except ValueError as error:
        raise ConfigError("Enter one literal IPv4 or IPv6 address.") from error
    parsed = ip_address(address)
    if mode in {Mode.PASSIVE, Mode.LAB} and (port is not None or public_advisories):
        raise ConfigError("This method uses passive evidence and local review. Select Quick or Full for active TCP or online research.")
    if mode is Mode.LAB and not parsed.is_loopback:
        raise ConfigError("Isolated Lab assessments require an exact loopback IP.")
    active = port is not None and not offline
    managed = port is None and not offline
    public = active and parsed.is_global and not parsed.is_multicast
    if port is not None and not valid_ports((port,)):
        raise ConfigError("Enter a valid TCP port.")
    if allow_public is None:
        # The terminal presents the appropriate approval wording in the scope review.
        allow_public = public
    name = name if name is not None else "target-" + uuid4().hex[:16]
    profile = RegisteredTarget(address, (port,) if port is not None else (), authorized_live=active, timeout_ms=3000,
                               allow_public=allow_public and active)
    try:
        target = validate_target(name, profile) if active else profile
        request = target.request(name, Path("."), mode, checks)
        scope_from_policy(request.inline_policy)
    except ConfigError as error:
        raise ConfigError("Scope is not eligible. Use a valid TCP port and explicitly opt in for a public IP.") from error
    source = (sources or {}).get(address) if managed and reuse_reviewed else None
    interface = source.interface if source and source.interface else "lo" if managed and reuse_reviewed and parsed.is_loopback else None
    diagnostic = Path(source.diagnostic) if source and source.diagnostic else None
    reuse_reviewed = reuse_reviewed and mode is not Mode.QUICK and not offline
    request = replace(request, approved=False, reuse_reviewed_evidence=reuse_reviewed, managed_inventory=managed,
                      public_advisories=public_advisories, monitor_interface=interface, diagnostic_source=diagnostic)
    summary = {
        "target": address,
        "mode": mode.value,
        "mode_scope": MODE_DESCRIPTIONS[mode],
        "tcp_ports": [port] if active else [],
        "operation": ("Active TCP connectivity · one connection attempt, no application payload or retries." if active else
                      f"Passive inventory · exact-IP evidence, approved monitor receipts (up to {MONITOR_WINDOW} seconds), "
                      "or local loopback listeners." if managed else
                      "Analyze locally supplied evidence without creating a network connection."),
        "run_budget_ms": 3000,
        "connection_timeout_ms": 2000 if active else None,
        "follow_up": ("One optional public CVE record lookup using its identifier only."
                      if public_advisories else "Offline recommendations only; no active industrial identification."),
        "public_opt_in": public,
        "reuse_reviewed_evidence": reuse_reviewed,
        "approval": "one run only",
    }
    if interface:
        summary["monitor_interface"] = interface
        summary["operation"] = f"Passive capture on {interface} · {CAPTURE_SECONDS} seconds, up to {PACKET_LIMIT} packets, exact IP only."
    if diagnostic:
        summary["diagnostic_source"] = True
        summary["operation"] += " Read the registered local diagnostic export."
    return AssessmentPlan(request, public, summary)


def describe(plan: AssessmentPlan) -> str:
    scope = plan.summary
    reuse = " Saved evidence for this IP may be reused." if scope.get("reuse_reviewed_evidence") else ""
    if not plan.request.live:
        return (f"{scope['target']} · {scope['mode']}\n{scope['operation']}\n"
                f"{scope['mode_scope']}\n{scope['follow_up']}{reuse} Approval applies only to this run.")
    return (f"{scope['target']} · {scope['mode']} · TCP/{scope['tcp_ports'][0]}"
            f"{' · public opt-in' if plan.public else ''}\n"
            f"{scope['operation']}\n"
            "Limits: 2 seconds per connection, 3 seconds total.\n"
            f"{scope['mode_scope']}\n{scope['follow_up']}{reuse} Approval applies only to this run.")
