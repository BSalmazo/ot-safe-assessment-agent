"""Approved local evidence inbox and passive Linux loopback listener inventory."""
from datetime import UTC, datetime
from hashlib import sha256
from ipaddress import ip_address
import json
from pathlib import Path
import stat
from struct import pack
from time import monotonic, sleep

from .evidence_intake import MAX_MANAGED_SELECTION, MAX_SELECTED_BYTES, read_selected

SUFFIXES = {".json", ".jsonl", ".log", ".xml", ".csv", ".pcap", ".pcapng", ".ek"}
TABLE_LIMIT = 4 * 1024 * 1024
MONITOR_WINDOW = 3


def _approved_directory(root, target):
    directory = root / str(target)
    if root.is_symlink() or directory.is_symlink():
        raise ValueError("An approved evidence directory must be local.")
    return directory if directory.is_dir() else None


def inbox_readiness(workspace, target):
    """Preview exact-IP sources without reading their content or touching the network."""
    if workspace is None:
        return False, False
    try:
        inbox = _approved_directory(workspace / "evidence", target)
        monitor = _approved_directory(workspace / "monitoring", target)
        found = False
        if inbox is not None:
            for index, path in enumerate(inbox.iterdir(), 1):
                if index > 128:
                    break
                if (not path.name.startswith(".") and path.suffix.lower() in SUFFIXES
                        and stat.S_ISREG(path.lstat().st_mode)):
                    found = True
                    break
        return found, monitor is not None
    except (OSError, ValueError):
        return False, False


def inbox_evidence(workspace, target, *, cancelled, acquired=b"", diagnostic=None, activity=None, wait_for_monitor=True):
    coverage = {}
    try:
        inbox = _approved_directory(workspace / "evidence", target)
        monitor = _approved_directory(workspace / "monitoring", target)
        if monitor is not None and wait_for_monitor:
            # External publishers finalize files using atomic rename. We only read
            # completed local receipts, and never start or control the recorder.
            coverage["monitor"] = "window_closed"
            deadline = monotonic() + MONITOR_WINDOW
            while not cancelled() and (remaining := deadline - monotonic()) > 0:
                sleep(min(0.1, remaining))
        if cancelled():
            return None, {"inbox": "cancelled", **coverage}
        if inbox is None and monitor is None and not acquired and diagnostic is None:
            return None, {"inbox": "absent"}
        paths = [diagnostic] if diagnostic else []
        size = len(acquired)
        rejected = 0
        for directory in (inbox, monitor):
            if directory is None:
                continue
            previous = len(paths)
            for index, path in enumerate(directory.iterdir(), 1):
                if index > 128:
                    return None, {"inbox": "limit_exceeded", **coverage}
                if path.name.startswith(".") or path.suffix.lower() not in SUFFIXES:
                    continue
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode):
                    rejected += 1
                    continue
                if path in paths:
                    continue
                paths.append(path)
                size += info.st_size
                if len(paths) + bool(acquired) > MAX_MANAGED_SELECTION or size > MAX_SELECTED_BYTES:
                    return None, {"inbox": "limit_exceeded", **coverage}
            if directory == monitor:
                coverage["monitor"] = "receipts_available" if len(paths) > previous else "no_receipts"
        if not paths and not acquired:
            return None, {"inbox": "rejected" if rejected else "empty", **coverage}
        result = read_selected(tuple(sorted(paths)), target, managed=True, cancelled=cancelled,
                               acquired=acquired, diagnostic=diagnostic, activity=activity)
        rejected += result.data["rejected_files"]
        if rejected:
            coverage["rejected_files"] = rejected
        status = "partial" if rejected else "absent" if inbox is None and monitor is None else "processed"
        return result, {"inbox": status, **coverage}
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return None, {"inbox": "rejected", **coverage}


def loopback_listeners(target):
    """Read only exact local binds on a loopback address, without opening a socket."""
    if not target.is_loopback:
        return None, "not_local_loopback"
    tables = ("tcp", "udp") if target.version == 4 else ("tcp6", "udp6")
    endpoints = set()
    try:
        for table in tables:
            with (Path("/proc/net") / table).open("rb") as stream:
                data = stream.read(TABLE_LIMIT + 1)
            if len(data) > TABLE_LIMIT:
                return None, "limit_exceeded"
            transport = table.rstrip("6")
            for entry in data.splitlines()[1:]:
                row = entry.split()
                if transport == "tcp" and row[3] != b"0A":
                    continue
                if transport == "udp" and int(row[2].split(b":")[1], 16):
                    continue
                address, port = row[1].split(b":")
                wire = b"".join(pack("=I", int(address[index:index + 8], 16))
                                for index in range(0, len(address), 8))
                if ip_address(wire) == target and (number := int(port, 16)):
                    endpoints.add((transport, number))
    except (OSError, ValueError, IndexError):
        return None, "unavailable"
    now = datetime.now(UTC).isoformat()
    reference = "local-listeners"
    source = {"reference": reference, "format": "linux_socket_table", "origin": "local",
              "matched_target": True, "first_observed": now, "last_observed": now,
              "sha256": sha256(json.dumps(sorted(endpoints)).encode()).hexdigest()}
    records = [{"side": "target_service", "transport": transport, "port": port,
                "state": "listening" if transport == "tcp" else "bound",
                "application": None, "basis": "local_socket_binding", "references": {reference: 1}}
               for transport, port in sorted(endpoints)]
    return {"sources": [source], "protocols": [], "endpoints": records}, "observed"


def merge_inventory(inventory, local):
    if inventory is None or local is None:
        return inventory or local
    return {**inventory, "sources": [*inventory["sources"], *local["sources"]],
            "endpoints": [*inventory["endpoints"], *local["endpoints"]],
            "protocols": [*inventory["protocols"], *local["protocols"]]}
