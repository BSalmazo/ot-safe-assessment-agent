from __future__ import annotations

from .authorization import deny_legacy_network

import platform
import socket
import subprocess
from dataclasses import dataclass
from typing import List, Optional


COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 139, 143, 389, 443, 445, 3389, 5000, 5985, 8000, 8080, 8443]
HTTP_PORTS = [80, 8080, 8000, 5000, 3000, 8443, 443]


@dataclass
class PreflightResult:
    target: str
    ping_ok: bool
    open_ports: List[int]

    @property
    def reachable(self) -> bool:
        return self.ping_ok or bool(self.open_ports)


def ping_target(target: str) -> bool:
    deny_legacy_network()
    if platform.system() == "Windows":
        cmd = ["ping", "-n", "1", "-w", "1000", target]
    else:
        cmd = ["ping", "-c", "1", "-W", "1", target]

    try:
        result = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
    except (subprocess.SubprocessError, FileNotFoundError):
        return False
    return result.returncode == 0


def tcp_port_open(target: str, port: int, timeout: float = 0.35) -> bool:
    deny_legacy_network()
    try:
        with socket.create_connection((target, port), timeout=timeout):
            return True
    except OSError:
        return False


def probe_common_ports(target: str, ports: Optional[List[int]] = None) -> List[int]:
    open_ports: List[int] = []
    for port in ports or COMMON_PORTS:
        if tcp_port_open(target, port):
            open_ports.append(port)
    return open_ports


def choose_base_url(target: str, open_ports: List[int]) -> str:
    for port in HTTP_PORTS:
        if port in open_ports:
            scheme = "https" if port in {443, 8443} else "http"
            if port in {80, 443}:
                return f"{scheme}://{target}"
            return f"{scheme}://{target}:{port}"
    return f"http://{target}"


def run_preflight(target: str) -> PreflightResult:
    ping_ok = ping_target(target)
    open_ports = probe_common_ports(target)
    return PreflightResult(target=target, ping_ok=ping_ok, open_ports=open_ports)
