"""Bounded passive acquisition on an explicitly scoped local capture interface."""
from dataclasses import dataclass
from os import X_OK, access, getxattr, read
from pathlib import Path
import re
from selectors import DefaultSelector, EVENT_READ
from signal import SIGINT
from subprocess import DEVNULL, PIPE, Popen, TimeoutExpired
from time import monotonic

CAPTURE_SECONDS = 3
PACKET_LIMIT = 1024
SNAP_LENGTH = 512
MAX_CAPTURE = 24 + PACKET_LIMIT * (16 + SNAP_LENGTH)
TCPDUMP = (Path("/usr/bin/tcpdump"), Path("/usr/sbin/tcpdump"))


def valid_interface(value):
    return (isinstance(value, str) and value != "any" and not value.isdecimal()
            and bool(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}", value)))


def capture_permission(binary):
    """Report a known Linux permission blocker without opening a capture socket."""
    try:
        values = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines() if ":" in line)
        raw = 1 << 13  # Linux CAP_NET_RAW.
        if int(values["CapEff"].strip(), 16) & raw:
            return True
        if not int(values["CapBnd"].strip(), 16) & raw or values["NoNewPrivs"].strip() == "1":
            return False
    except (OSError, KeyError, ValueError):
        return None
    try:
        capability = getxattr(binary, "security.capability")
        permitted = int.from_bytes(capability[4:8], "little")
        return len(capability) >= 12 and bool(permitted & raw)
    except OSError:
        return bool(binary.stat().st_mode & 0o4000) if binary.is_file() else False


def installed_collector():
    return next((path for path in TCPDUMP if path.is_file() and access(path, X_OK)), None)


@dataclass(frozen=True)
class CaptureReceipt:
    status: str
    data: bytes = b""
    dropped: int = 0


def capture_passively(target, interface, *, cancelled, ready):
    if (not valid_interface(interface) or target.is_loopback != (interface == "lo")
            or target.is_multicast or target.is_unspecified):
        return CaptureReceipt("invalid_interface")
    binary = installed_collector()
    if binary is None:
        return CaptureReceipt("collector_unavailable")
    # -p leaves promiscuous mode under the network administrator's control.
    command = [str(binary), "-p", "-n", "-U", "-i", interface, "-y", "EN10MB",
               "-s", str(SNAP_LENGTH), "-c", str(PACKET_LIMIT), "-w", "-",
               "host", str(target), "and", "(", "tcp", "or", "udp", ")"]
    try:
        with Popen(command, stdin=DEVNULL, stdout=PIPE, stderr=PIPE, cwd="/", env={"LC_ALL": "C"}) as child:
            return _collect(child, cancelled, ready)
    except OSError:
        return CaptureReceipt("collector_unavailable")


def _collect(child, cancelled, ready):
    payload, diagnostic = bytearray(), bytearray()
    started = stopping = False
    deadline = monotonic() + 2
    try:
        with DefaultSelector() as selector:
            selector.register(child.stdout, EVENT_READ, payload)
            selector.register(child.stderr, EVENT_READ, diagnostic)
            while selector.get_map():
                if cancelled():
                    return CaptureReceipt("cancelled")
                if monotonic() >= deadline:
                    if stopping:
                        return CaptureReceipt("collector_timeout")
                    if child.poll() is None:
                        child.send_signal(SIGINT)
                    stopping, deadline = True, monotonic() + 1
                for event, _ in selector.select(0.05):
                    block = read(event.fd, 65536)
                    if not block:
                        selector.unregister(event.fd)
                        continue
                    buffer = event.data
                    buffer.extend(block)
                    if len(payload) > MAX_CAPTURE or len(diagnostic) > 16384:
                        return CaptureReceipt("collector_limit")
                    if not started and not stopping and b"listening on " in diagnostic:
                        started, deadline = True, monotonic() + CAPTURE_SECONDS
                        ready()
        try:
            code = child.wait(timeout=0.25)
        except TimeoutExpired:
            return CaptureReceipt("collector_timeout")
        if code or not started:
            lower = diagnostic.lower()
            return CaptureReceipt("permission_denied" if b"permission" in lower or b"not permitted" in lower
                                  else "collector_failed")
        if len(payload) <= 24:
            return CaptureReceipt("no_visible_packets")
        loss = re.search(rb"([0-9]{1,10}) packets? dropped by kernel", diagnostic)
        return CaptureReceipt("observed" if stopping else "packet_limit_reached", bytes(payload),
                              dropped=int(loss[1]) if loss else 0)
    finally:
        if child.poll() is None:
            child.kill()
