from __future__ import annotations

from .authorization import deny_legacy_network

import shutil
import subprocess
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional


def nmap_available() -> bool:
    return shutil.which("nmap") is not None


def _run_nmap(args: List[str], timeout: int = 30) -> Optional[str]:
    deny_legacy_network()
    if not nmap_available():
        return None
    try:
        result = subprocess.run(
            ["nmap", *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode not in (0, 1):
        return None
    return result.stdout


def parse_nmap_xml(xml_text: str) -> Dict[str, Any]:
    ports: List[int] = []
    services: Dict[str, Dict[str, Any]] = {}
    if not xml_text.strip():
        return {"ports": ports, "services": services}

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return {"ports": ports, "services": services}

    for port in root.findall(".//port"):
        port_id = port.get("portid")
        state = port.find("state")
        if not port_id or state is None or state.get("state") != "open":
            continue

        port_num = int(port_id)
        ports.append(port_num)
        service = port.find("service")
        services[str(port_num)] = {
            "name": service.get("name") if service is not None else None,
            "product": service.get("product") if service is not None else None,
            "version": service.get("version") if service is not None else None,
            "extrainfo": service.get("extrainfo") if service is not None else None,
            "tunnel": service.get("tunnel") if service is not None else None,
            "method": service.get("method") if service is not None else None,
        }

    return {"ports": sorted(set(ports)), "services": services}


def service_fingerprint(target: str, ports: List[int]) -> Dict[str, Any]:
    if not ports:
        args = ["-Pn", "-T3", "-sV", "--version-light", "--host-timeout", "25s", "--top-ports", "1000", "-oX", "-", target]
    else:
        port_list = ",".join(str(port) for port in sorted(set(ports)))
        args = ["-Pn", "-T3", "-sV", "--version-light", "--host-timeout", "25s", "-p", port_list, "-oX", "-", target]

    xml_text = _run_nmap(args)
    if xml_text is None:
        return {"available": False, "ports": [], "services": {}, "args": args}

    parsed = parse_nmap_xml(xml_text)
    parsed["available"] = True
    parsed["args"] = args
    return parsed
