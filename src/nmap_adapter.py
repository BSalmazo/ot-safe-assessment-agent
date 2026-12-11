"""Managed Nmap TCP inventory for the fixed, disconnected Lab profile."""
from os import X_OK, access, read
from pathlib import Path
import re
from selectors import DefaultSelector, EVENT_READ
from subprocess import DEVNULL, PIPE, Popen, TimeoutExpired
from tempfile import TemporaryDirectory
from time import monotonic
from xml.etree.ElementTree import ParseError

from .authorization import authorize_tcp
from .contracts import RunStatus
from .inventory_import import nmap_document, project_inventory
from .lab_discovery import LAB_BUDGET_MS, LAB_CONNECTION_MS, LAB_PORTS, exact_lab_scope, isolated_namespace
from .target_models import PortState

NMAP = Path("/usr/bin/nmap")
NMAP_DATA = Path("/usr/share/nmap")
MAX_OUTPUT = 64 * 1024
PORT_LIST = ",".join(map(str, LAB_PORTS))
TCP_STATES = {"open": PortState.OPEN, "closed": PortState.REFUSED, "filtered": PortState.FILTERED}


class NmapError(Exception):
    def __init__(self, status, reason):
        super().__init__(reason)
        self.status = status


def nmap_available():
    return NMAP.is_file() and access(NMAP, X_OK) and (NMAP_DATA / "nmap-services").is_file()


def discover(scope, asset, *, approved, remaining_ms, cancelled, started=lambda: None):
    """Execute one immutable profile after checking every authorized endpoint."""
    if not exact_lab_scope(scope, asset) or not isolated_namespace():
        raise NmapError(RunStatus.DENIED, "invalid_nmap_lab_scope")
    budget = min(remaining_ms, LAB_BUDGET_MS, scope.timeout_ms)
    for port in LAB_PORTS:
        decision = authorize_tcp(scope, asset, port, approved=approved, timeout_ms=min(budget, LAB_CONNECTION_MS),
                                 remaining_ms=budget)
        if not decision.allowed:
            raise NmapError(RunStatus.DENIED, decision.code)
    if not nmap_available():
        raise NmapError(RunStatus.UNAVAILABLE, "nmap_dependency_unavailable")
    if cancelled():
        raise NmapError(RunStatus.CANCELLED, "operator_cancelled")
    command = [str(NMAP), "--datadir", str(NMAP_DATA), "--unprivileged", "-sT", "-Pn", "-n",
               "--disable-arp-ping", "--max-retries", "0", "--host-timeout", "2s", "--scan-delay", "20ms",
               "--max-rtt-timeout", "250ms", "--initial-rtt-timeout", "250ms", "-p", PORT_LIST, "-oX", "-"]
    if asset.address.version == 6:
        command.append("-6")
    command.append(str(asset.address))
    deadline = monotonic() + budget / 1000
    try:
        with TemporaryDirectory(prefix="otsafe-nmap-") as directory, Popen(
            command, stdin=DEVNULL, stdout=PIPE, stderr=DEVNULL, cwd=directory,
            env={"HOME": directory, "LC_ALL": "C"},
        ) as child:
            started()
            data = _collect(child, deadline, cancelled)
    except OSError as error:
        raise NmapError(RunStatus.FAILED, "nmap_start_failed") from error
    try:
        return managed_inventory(data, str(asset.address))
    except (ValueError, ParseError) as error:
        raise NmapError(RunStatus.PARTIAL, "nmap_output_incomplete_or_invalid") from error


def _collect(child, deadline, cancelled):
    data = bytearray()
    try:
        with DefaultSelector() as selector:
            selector.register(child.stdout, EVENT_READ)
            while selector.get_map():
                if cancelled():
                    raise NmapError(RunStatus.CANCELLED, "operator_cancelled")
                if not isolated_namespace():
                    raise NmapError(RunStatus.PARTIAL, "lab_namespace_changed")
                left = deadline - monotonic()
                if left <= 0:
                    raise NmapError(RunStatus.PARTIAL, "nmap_budget_exhausted")
                for event, _ in selector.select(min(0.05, left)):
                    block = read(event.fd, MAX_OUTPUT + 1 - len(data))
                    if not block:
                        selector.unregister(event.fd)
                        continue
                    data.extend(block)
                    if len(data) > MAX_OUTPUT:
                        raise NmapError(RunStatus.FAILED, "nmap_output_limit")
        if child.wait(timeout=max(0, deadline - monotonic())):
            raise NmapError(RunStatus.FAILED, "nmap_exit_failed")
        return bytes(data)
    except TimeoutExpired as error:
        raise NmapError(RunStatus.PARTIAL, "nmap_budget_exhausted") from error
    finally:
        if child.poll() is None:
            child.kill()


def managed_inventory(data, target):
    """Check result scope before passing XML through the existing Nmap importer."""
    root = nmap_document(data)
    scans, hosts = root.findall("scaninfo"), root.findall("host")
    finished = root.find("runstats/finished")
    if (root.get("scanner") != "nmap" or len(scans) != 1 or len(hosts) != 1
            or finished is None or finished.get("exit") != "success"
            or any(scans[0].get(key) != value for key, value in
                   {"type": "connect", "protocol": "tcp", "services": PORT_LIST}.items())
            or [(node.get("addr"), node.get("addrtype")) for node in hosts[0].findall("address")] !=
               [(target, "ipv6" if ":" in target else "ipv4")]):
        raise ValueError("Unexpected Nmap scan scope or completion status.")
    for node in hosts[0].findall("ports/port/service"):
        if node.get("method") != "table":
            raise ValueError("Unexpected Nmap service evidence.")
    version = root.get("version", "")
    provenance = {"adapter": "managed_nmap", "profile": "isolated_tcp_connect"}
    if re.fullmatch(r"[0-9.]{1,16}", version):
        provenance["tool_version"] = version
    inventory = project_inventory((("nmap", "live", data, provenance),), target)
    rows = {}
    for row in inventory["endpoints"]:
        port, state = row["port"], row["state"]
        if row["transport"] != "tcp" or port not in LAB_PORTS or port in rows or state not in TCP_STATES:
            raise ValueError("Unexpected Nmap endpoint.")
        if state != "open":
            row.update(application=None, basis="nmap_connect")
        elif not row["application"]:
            row["basis"] = "nmap_connect"
        rows[port] = TCP_STATES[state]
    if len(rows) != len(hosts[0].findall("ports/port")):
        raise ValueError("Invalid explicit Nmap endpoint.")
    collapsed = hosts[0].findall("ports/extraports")
    missing = set(LAB_PORTS) - rows.keys()
    if missing and len(collapsed) == 1 and collapsed[0].get("count") == str(len(missing)):
        state = collapsed[0].get("state")
        if state in {"closed", "filtered"}:
            for port in sorted(missing):
                rows[port] = TCP_STATES[state]
                inventory["endpoints"].append({"side": "target_service", "transport": "tcp", "port": port,
                                               "state": state, "application": None, "basis": "nmap_connect",
                                               "references": {inventory["sources"][0]["reference"]: 1}})
    return inventory, rows
