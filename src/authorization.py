"""Deny-by-default authorization for offline and scoped TCP observations."""
from datetime import datetime
from ipaddress import ip_address, ip_network
from typing import NoReturn
from urllib.parse import urlsplit

from .contracts import Asset, AuthorizationDecision, DecisionCode, Operation, Profile, Scope


PROFILE_OPERATIONS = {
    Profile.OFFLINE_ANALYSIS: frozenset({Operation.INVENTORY, Operation.SIMULATED_BANNER}),
    Profile.NETWORK_DISCOVERY: frozenset({Operation.NETWORK_DISCOVERY, Operation.TCP_CONNECT}),
    Profile.OT_ASSESSMENT: frozenset({Operation.INVENTORY, Operation.OT_READ_ONLY}),
    Profile.AUTHORIZED_LAB: frozenset({Operation.LAB_NETWORK}),
    Profile.WEB_API_ASSESSMENT: frozenset({Operation.WEB_API_NETWORK}),
}
OFFLINE_OPERATIONS = frozenset({Operation.INVENTORY, Operation.SIMULATED_BANNER})


# These address ranges are eligible without a separate public-address opt-in.
LAB_NETWORKS = tuple(ip_network(net) for net in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7",
))


def _lab_address(address) -> bool:
    return getattr(address, "scope_id", None) is None and any(address in net for net in LAB_NETWORKS)


def _eligible_tcp_address(address, networks, allow_public: bool) -> bool:
    if _lab_address(address):
        return True
    return (
        allow_public is True
        and address.is_global
        and not address.is_multicast
        and not address.is_reserved
        and getattr(address, "scope_id", None) is None
        and getattr(address, "ipv4_mapped", None) is None
        and any(net.prefixlen == address.max_prefixlen and address in net for net in networks)
    )


def valid_ports(ports: object) -> bool:
    return (
        isinstance(ports, (list, tuple))
        and 0 < len(ports) <= 32
        and all(type(port) is int and 1 <= port <= 65535 for port in ports)
        and len(set(ports)) == len(ports)
    )


def scope_from_policy(config: dict) -> Scope:
    raw = config.get("scope")
    network = config.get("network")
    allowed = config.get("allowed_actions")
    blocked = config.get("blocked_actions", [])
    passive = config.get("passive_only", True)
    approval = config.get("require_explicit_active_approval", True)
    if (
        not isinstance(raw, dict)
        or not isinstance(network, dict)
        or type(passive) is not bool
        or type(approval) is not bool
        or not all(isinstance(items, list) and all(isinstance(item, str) for item in items)
                   for items in (allowed, blocked))
    ):
        raise ValueError(DecisionCode.INVALID_SCOPE)

    subnets = raw.get("allowed_subnets")
    assets = raw.get("allowed_assets")
    timeout_ms = network.get("timeout_ms")
    if (
        not isinstance(subnets, list)
        or not subnets
        or not all(isinstance(net, str) for net in subnets)
        or not isinstance(assets, list)
        or not assets
        or not all(isinstance(item, str) and item.strip() for item in assets)
        or type(timeout_ms) is not int
        or not 0 < timeout_ms <= 3_600_000
    ):
        raise ValueError(DecisionCode.INVALID_SCOPE)

    mode = config.get("mode")
    aliases = {
        "ot_passive": Profile.OT_ASSESSMENT,
        "offline_simulation": Profile.OFFLINE_ANALYSIS,
        "controlled_assessment": Profile.WEB_API_ASSESSMENT,
        "legacy_lab": Profile.AUTHORIZED_LAB,
        "ctf": Profile.AUTHORIZED_LAB,
    }
    if mode is None:
        if not passive:
            raise ValueError(DecisionCode.INVALID_SCOPE)
        profile = Profile.OT_ASSESSMENT
    elif isinstance(mode, str):
        if (mode == "ot_passive" and not passive) or (mode == "offline_simulation" and passive):
            raise ValueError(DecisionCode.INVALID_SCOPE)
        profile = aliases[mode] if mode in aliases else Profile(mode)
    else:
        raise ValueError(DecisionCode.INVALID_SCOPE)
    operations = frozenset(operation for operation in Operation if operation in allowed and operation not in blocked
                           and (not passive or operation is Operation.INVENTORY))
    networks = tuple(ip_network(value) for value in subnets)
    allow_public = network.get("allow_public_tcp", False)
    if type(allow_public) is not bool:
        raise ValueError(DecisionCode.INVALID_SCOPE)
    endpoints = set()
    raw_endpoints = raw.get("tcp_targets", [])
    if not isinstance(raw_endpoints, list) or len(raw_endpoints) > 128:
        raise ValueError(DecisionCode.INVALID_SCOPE)
    for endpoint in raw_endpoints:
        if not isinstance(endpoint, dict):
            raise ValueError(DecisionCode.INVALID_SCOPE)
        asset_id, host, ports = (endpoint.get(key) for key in ("asset_id", "ip", "ports"))
        if (
            not isinstance(asset_id, str) or asset_id not in assets
            or not isinstance(host, str)
            or not valid_ports(ports)
        ):
            raise ValueError(DecisionCode.INVALID_SCOPE)
        address = ip_address(host)
        if not _eligible_tcp_address(address, networks, allow_public) or not any(address in net for net in networks):
            raise ValueError(DecisionCode.INVALID_SCOPE)
        endpoints.update((asset_id, address, port) for port in ports)
    window = config.get("change_window", {})
    if not isinstance(window, dict) or type(window.get("enabled", False)) is not bool:
        raise ValueError(DecisionCode.INVALID_SCOPE)
    interval = None
    if window.get("enabled"):
        start = datetime.strptime(window["start"], "%H:%M").time()
        end = datetime.strptime(window["end"], "%H:%M").time()
        interval = (start, end)
    return Scope(profile, networks, frozenset(assets), operations, timeout_ms, frozenset(endpoints), interval, allow_public)


def authorize(scope: Scope | None, operation: Operation, asset: Asset | None,
              *, approved: bool = False) -> AuthorizationDecision:
    if (
        not isinstance(scope, Scope)
        or not isinstance(scope.profile, Profile)
        or not scope.asset_ids
        or not scope.networks
        or type(scope.timeout_ms) is not int
        or not 0 < scope.timeout_ms <= 3_600_000
    ):
        return AuthorizationDecision(DecisionCode.INVALID_SCOPE)
    if asset is None or asset.asset_id not in scope.asset_ids or not any(
        asset.address in network for network in scope.networks
    ):
        return AuthorizationDecision(DecisionCode.OUT_OF_SCOPE)
    if (
        not isinstance(operation, Operation)
        or operation not in scope.operations
        or operation not in PROFILE_OPERATIONS[scope.profile]
    ):
        return AuthorizationDecision(DecisionCode.OPERATION_DENIED)
    if scope.change_window is not None:
        start, end = scope.change_window
        now = datetime.now().time()
        within_window = start <= now <= end if start <= end else now >= start or now <= end
        if not within_window:
            return AuthorizationDecision(DecisionCode.OUTSIDE_WINDOW)
    if operation not in OFFLINE_OPERATIONS:
        return AuthorizationDecision(DecisionCode.NETWORK_DISABLED)
    if operation is Operation.SIMULATED_BANNER and approved is not True:
        return AuthorizationDecision(DecisionCode.APPROVAL_REQUIRED)
    return AuthorizationDecision(DecisionCode.ALLOWED)


def authorize_tcp(scope: Scope | None, asset: Asset, port: int, *, approved: bool,
                  timeout_ms: int, remaining_ms: int) -> AuthorizationDecision:
    decision = authorize(scope, Operation.TCP_CONNECT, asset)
    if decision.code is not DecisionCode.NETWORK_DISABLED:
        return decision
    assert scope is not None
    if approved is not True:
        return AuthorizationDecision(DecisionCode.APPROVAL_REQUIRED)
    if (
        not _eligible_tcp_address(asset.address, scope.networks, scope.allow_public_tcp)
        or type(port) is not int
        or (asset.asset_id, asset.address, port) not in scope.tcp_endpoints
    ):
        return AuthorizationDecision(DecisionCode.OUT_OF_SCOPE)
    if (
        type(timeout_ms) is not int or type(remaining_ms) is not int
        or not 0 < timeout_ms <= min(scope.timeout_ms, remaining_ms, 2000)
    ):
        return AuthorizationDecision(DecisionCode.BUDGET_DENIED)
    return AuthorizationDecision(DecisionCode.ALLOWED)


def _origin(url: str) -> tuple[str, str, int]:
    if any(ord(char) <= 32 or ord(char) == 127 for char in url) or "\\" in url:
        raise ValueError("invalid URL")
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username is not None:
        raise ValueError("invalid origin")
    port = parsed.port
    if port == 0:
        raise ValueError("invalid port")
    return parsed.scheme, parsed.hostname, port or (443 if parsed.scheme == "https" else 80)


def assess_destination(scope: Scope | None, asset: Asset, url: str, effective_ip: str,
                       *, operation: Operation, timeout_ms: int, remaining_ms: int,
                       previous_url: str | None = None) -> AuthorizationDecision:
    """Evaluate synthetic transport inputs without resolving names or opening sockets."""
    if not isinstance(operation, Operation) or operation in OFFLINE_OPERATIONS:
        return AuthorizationDecision(DecisionCode.OPERATION_DENIED)
    decision = authorize(scope, operation, asset)
    if decision.code is not DecisionCode.NETWORK_DISABLED:
        return decision
    assert scope is not None
    if (
        type(timeout_ms) is not int
        or type(remaining_ms) is not int
        or not 0 < timeout_ms <= min(scope.timeout_ms, remaining_ms)
    ):
        return AuthorizationDecision(DecisionCode.BUDGET_DENIED)
    try:
        origin = _origin(url)
        address = ip_address(effective_ip)
        if previous_url is not None and _origin(previous_url) != origin:
            return AuthorizationDecision(DecisionCode.REDIRECT_DENIED)
        # Only inventoried literal addresses are understood by this foundation.
        if ip_address(origin[1]) != address or getattr(address, "scope_id", None) is not None:
            return AuthorizationDecision(DecisionCode.INVALID_DESTINATION)
    except ValueError:
        return AuthorizationDecision(DecisionCode.INVALID_DESTINATION)
    if address != asset.address:
        return AuthorizationDecision(DecisionCode.OUT_OF_SCOPE)
    return decision


class AuthorizationError(RuntimeError):
    def __init__(self, decision: AuthorizationDecision) -> None:
        super().__init__(decision.code)
        self.decision = decision


def deny_legacy_network() -> NoReturn:
    """Stop dormant legacy network helpers before any external side effect."""
    raise AuthorizationError(AuthorizationDecision(DecisionCode.NETWORK_DISABLED))
