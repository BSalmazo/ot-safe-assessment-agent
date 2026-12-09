"""A first-run plan describes one bounded TCP handshake and grants no authority."""
from dataclasses import dataclass, replace
from ipaddress import ip_address
from pathlib import Path
from uuid import uuid4

from .operator_config import ConfigError, RegisteredTarget, validate_target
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


def propose(ip: str, mode: Mode, *, port: int = 102, allow_public: bool | None = False,
            checks: tuple[FollowUp, ...] = ()) -> AssessmentPlan:
    if not isinstance(ip, str) or "%" in ip:
        raise ConfigError("Enter one literal IPv4 or IPv6 address.")
    try:
        address = str(ip_address(ip))
    except ValueError as error:
        raise ConfigError("Enter one literal IPv4 or IPv6 address.") from error
    parsed = ip_address(address)
    public = parsed.is_global and not parsed.is_multicast
    if allow_public is None:
        # The terminal presents the appropriate approval wording in the scope review.
        allow_public = public
    name = "target-" + uuid4().hex[:16]
    profile = RegisteredTarget(address, (port,), authorized_live=True, timeout_ms=3000,
                               allow_public=allow_public)
    try:
        target = validate_target(name, profile)
    except ConfigError as error:
        raise ConfigError("Scope is not eligible. Use a valid TCP port and explicitly opt in for a public IP.") from error
    request = replace(target.request(name, Path("."), mode, checks), approved=False)
    summary = {
        "target": address,
        "mode": mode.value,
        "tcp_ports": [port],
        "operation": "One TCP connection attempt; no application payload or retries.",
        "run_budget_ms": 3000,
        "connection_timeout_ms": 2000,
        "follow_up": "Offline recommendations only; no active industrial identification.",
        "public_opt_in": public,
        "approval": "one run only",
    }
    return AssessmentPlan(request, public, summary)


def describe(plan: AssessmentPlan) -> str:
    scope = plan.summary
    return (f"{scope['target']} · {scope['mode']} · TCP/{scope['tcp_ports'][0]}"
            f"{' · public opt-in' if plan.public else ''}\n"
            f"{scope['operation']}\n"
            "Limits: 2 seconds per connection, 3 seconds total.\n"
            f"{scope['follow_up']} Approval applies only to this run.")
