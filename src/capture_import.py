"""One fixed offline conversion path for explicitly selected PCAPNG files."""
from ipaddress import ip_address
from pathlib import Path
from selectors import DefaultSelector, EVENT_READ
from subprocess import DEVNULL, PIPE, Popen, TimeoutExpired
from tempfile import TemporaryDirectory, TemporaryFile
from time import monotonic

from .inventory_import import MAX_BYTES

# Use the distro-installed binary, independent of user PATH or the selected file.
TSHARK = Path("/usr/bin/tshark")
PREFIX_PACKETS = 20_000
FIELDS = (
    "frame.protocols", "frame.time_epoch", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport", "_ws.malformed",
)


def offline_capture_fields(data, target, *, prefix=False, cancelled=lambda: False):
    if not TSHARK.is_file():
        raise ValueError("This capture needs the optional system TShark package for offline conversion.")
    address = ip_address(target)
    header = "ip" if address.version == 4 else "ipv6"
    with TemporaryDirectory(prefix="otsafe-dissect-") as home, TemporaryFile() as capture:
        capture.write(data)
        capture.seek(0)
        command = [str(TSHARK), "-n", "-r", "-", "-Y", f"{header}.addr == {address}", "-T", "json"]
        if prefix:
            command.extend(("-c", str(PREFIX_PACKETS)))
        for field in FIELDS:
            command.extend(("-e", field))
        with Popen(command, cwd=home, stdin=capture, stdout=PIPE, stderr=DEVNULL, env={
            "HOME": home, "XDG_CONFIG_HOME": home, "XDG_DATA_HOME": home,
            "PATH": "/usr/bin:/bin", "LC_ALL": "C",
        }) as child, DefaultSelector() as selector:
            selector.register(child.stdout, EVENT_READ)
            result = bytearray()
            deadline = monotonic() + 8
            try:
                while True:
                    if cancelled() or monotonic() >= deadline:
                        raise ValueError("Offline capture conversion was stopped or reached its time limit.")
                    if selector.select(0.1):
                        block = child.stdout.read1(65536)
                        if not block:
                            break
                        result.extend(block)
                        if len(result) > MAX_BYTES:
                            raise ValueError("The capture contains too much scoped data. Select a smaller capture window.")
                try:
                    code = child.wait(timeout=max(0.01, deadline - monotonic()))
                except TimeoutExpired as error:
                    raise ValueError("Offline capture conversion exceeded its time limit.") from error
                if code:
                    raise ValueError("TShark could not read this capture file.")
                return bytes(result)
            finally:
                if child.poll() is None:
                    child.kill()
