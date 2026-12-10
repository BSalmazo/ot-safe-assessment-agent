"""Fixed, zero-payload TCP observations for a disconnected Linux lab."""
import socket
import sys

from .contracts import Operation, Profile

# These are coverage points, not proof of protocol or device identity.
LAB_HINTS = {
    102: "iso_on_tcp_or_s7", 502: "modbus_tcp", 1883: "mqtt", 4840: "opc_ua",
    8080: "http", 8443: "https", 44818: "ethernet_ip_cip",
}
LAB_PORTS = tuple(sorted((*LAB_HINTS, 18081)))
LAB_CONNECTION_MS = 250
LAB_BUDGET_MS = 2500


def isolated_namespace():
    if sys.platform != "linux":
        return False
    try:
        return [name for _, name in socket.if_nameindex()] == ["lo"]
    except OSError:
        return False


def exact_lab_scope(scope, asset):
    return (asset.address.is_loopback and scope.profile is Profile.NETWORK_DISCOVERY
            and scope.asset_ids == {asset.asset_id} and len(scope.networks) == 1
            and scope.networks[0].prefixlen == asset.address.max_prefixlen
            and asset.address in scope.networks[0] and not scope.allow_public_tcp
            and scope.operations == {Operation.TCP_CONNECT}
            and scope.tcp_endpoints == {(asset.asset_id, asset.address, port) for port in LAB_PORTS})
