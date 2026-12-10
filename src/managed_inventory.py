"""Approved local evidence inbox and passive Linux loopback listener inventory."""
from datetime import UTC, datetime
from hashlib import sha256
from ipaddress import ip_address
import json
from pathlib import Path
import stat
from struct import pack

from .evidence_intake import MAX_SELECTED_BYTES, MAX_SELECTION, read_selected

SUFFIXES = {".json", ".jsonl", ".log", ".xml", ".csv", ".pcap", ".pcapng", ".ek"}
TABLE_LIMIT = 4 * 1024 * 1024


def inbox_evidence(workspace, target, *, cancelled):
    root = workspace / "evidence"
    directory = root / str(target)
    if not directory.exists():
        return None, "absent"
    if root.is_symlink() or directory.is_symlink():
        return None, "rejected"
    try:
        paths = []
        size = 0
        for index, path in enumerate(directory.iterdir(), 1):
            if index > 128:
                return None, "limit_exceeded"
            if path.name.startswith(".") or path.suffix.lower() not in SUFFIXES:
                continue
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode):
                return None, "rejected"
            paths.append(path)
            size += info.st_size
            if len(paths) > MAX_SELECTION or size > MAX_SELECTED_BYTES:
                return None, "limit_exceeded"
        if not paths:
            return None, "empty"
        return read_selected(tuple(sorted(paths)), target, cancelled=cancelled), "processed"
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return None, "rejected"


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


def with_local_inventory(inventory, local):
    if inventory is None or local is None:
        return inventory or local
    return {**inventory, "sources": [*inventory["sources"], *local["sources"]],
            "endpoints": [*inventory["endpoints"], *local["endpoints"]]}
