"""Fixed, zero-payload TCP observations for a disconnected Linux lab."""
import socket
import sys

from .contracts import Operation, Profile

LAB_PORTS = (102, 502, 1883, 4840, 8080, 8443, 18081, 44818)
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
