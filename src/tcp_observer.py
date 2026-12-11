"""One bounded TCP handshake. No DNS names, application bytes or retries."""
import errno
import socket
from collections.abc import Callable

from .authorization import AuthorizationError, authorize_tcp
from .contracts import Asset, IPAddress, Scope
from .target_models import PortState

Connector = Callable[[IPAddress, int, float], PortState]


def observe_tcp(scope: Scope, asset: Asset, port: int, *, approved: bool,
                timeout_ms: int, remaining_ms: int, connector: Connector | None = None) -> PortState:
    decision = authorize_tcp(scope, asset, port, approved=approved, timeout_ms=timeout_ms, remaining_ms=remaining_ms)
    if not decision.allowed:
        raise AuthorizationError(decision)
    try:
        if connector is None:
            family = socket.AF_INET if asset.address.version == 4 else socket.AF_INET6
            with socket.socket(family, socket.SOCK_STREAM) as connection:
                connection.settimeout(timeout_ms / 1000)
                connection.connect((str(asset.address), port))
            return PortState.OPEN
        state = connector(asset.address, port, timeout_ms / 1000)
    except ConnectionRefusedError:
        return PortState.REFUSED
    except TimeoutError:
        return PortState.TIMED_OUT
    except OSError as error:
        if error.errno in {errno.ENETUNREACH, errno.EHOSTUNREACH}:
            return PortState.UNREACHABLE
        return PortState.ERROR
    return state if isinstance(state, PortState) else PortState.ERROR
