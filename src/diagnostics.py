"""Inspect the current installation without importing optional modules or running tools."""
from dataclasses import asdict
from importlib.metadata import PackageNotFoundError, version
from importlib.util import find_spec
import platform
from shutil import which
import sys

from .capabilities import LEGACY_CAPABILITIES
from .capture_import import TSHARK
from .lab_discovery import isolated_namespace
from .monitor_acquisition import TCPDUMP
from .nmap_adapter import nmap_available


def _module(name: str, distribution: str) -> dict:
    try:
        found = find_spec(name) is not None
    except (ImportError, ValueError):
        found = False
    try:
        installed_version = version(distribution) if found else None
    except PackageNotFoundError:
        installed_version = None
    return {"status": "installed" if found else "missing", "version": installed_version}


def lab_discovery_status():
    if not nmap_available():
        return "missing_dependency"
    return "available" if isolated_namespace() else "isolation_required"


LAB_GUIDANCE = {
    "available": "System Nmap is ready in this isolated lab.",
    "missing_dependency": "System Nmap is missing. Use the offline bundle's scripts/lab-workbench.sh to start a supported lab.",
    "isolation_required": "Use the offline bundle's scripts/lab-workbench.sh to start a supported isolated lab.",
}


def dependency_status() -> dict:
    system = platform.system()
    architecture = platform.machine().lower()
    platform_supported = system == "Linux" and architecture in {"x86_64", "amd64", "aarch64", "arm64"}
    python_supported = sys.version_info[:2] in {(3, 11), (3, 12), (3, 13)}
    required = {"PyYAML": _module("yaml", "PyYAML")}
    optional = {"openai": _module("openai", "openai"), "paramiko": _module("paramiko", "paramiko"), "textual": _module("textual", "textual")}
    for name in ("ping", "curl", "whatweb", "nuclei", "searchsploit"):
        optional[name] = {"status": "installed" if which(name) else "missing"}
    optional["docker"] = {"status": "installed" if which("docker") else "missing"}
    optional["nmap"] = {"status": "installed" if nmap_available() else "missing"}
    optional["tcpdump"] = {"status": "installed" if any(path.is_file() for path in TCPDUMP) else "missing"}
    optional["tshark"] = {"status": "installed" if TSHARK.is_file() else "missing"}
    for module, distribution in (("pymodbus", "pymodbus"), ("snap7", "python-snap7"), ("asyncua", "asyncua")):
        optional[module] = _module(module, distribution)
    for name in optional:
        optional[name]["workbench_support"] = "optional" if name in {
            "openai", "textual", "nmap", "tcpdump", "tshark", "pymodbus", "snap7", "asyncua", "docker",
        } else "unsupported"

    core = "available"
    if not platform_supported or not python_supported:
        core = "unsupported"
    elif required["PyYAML"]["status"] == "missing":
        core = "missing_dependency"
    return {
        "schema_version": 1,
        "platform": {"system": system, "architecture": architecture, "supported": platform_supported},
        "python": {"version": platform.python_version(), "supported": python_supported},
        "required": required,
        "optional": optional,
        "features": {
            "web_ui": {"status": core, "binding": "127.0.0.1"},
            "target_fixture_assessment": {"status": core},
            "target_tcp_connect": {"status": core, "requires_explicit_approval": True},
            "managed_nmap": {
                "status": core if core != "available" else lab_discovery_status(),
                "requires_explicit_approval": True,
            },
            "offline_inventory": {"status": core},
            "offline_banner_simulation": {"status": core},
            "operator_tui": {
                "status": core if core != "available" else
                "available" if optional["textual"]["status"] == "installed" else "missing_dependency",
            },
            "local_analysis_api": {"status": "available" if python_supported else "unsupported"},
            "openai_adapter": {
                "status": "unsupported" if not python_supported else
                "available" if optional["openai"]["status"] == "installed" else "missing_dependency",
                "requires_configuration": True,
            },
            **{feature.value: asdict(details) for feature, details in LEGACY_CAPABILITIES.items()},
        },
    }


def describe_dependencies(status):
    platform = status["platform"]
    python = status["python"]
    features = status["features"]
    names = {
        "offline_inventory": "Offline evidence and local reports",
        "target_tcp_connect": "Authorized TCP connectivity",
        "managed_nmap": "Managed Nmap lab inventory",
        "operator_tui": "Terminal workbench",
        "web_ui": "Loopback workbench",
    }
    states = {"available": "Available", "unsupported": "Unsupported on this platform",
              "missing_dependency": "Missing prerequisite", "isolation_required": "Loopback-only Linux namespace required"}
    lines = [
        "OT Safe · installation and capabilities",
        f"{platform['system']} {platform['architecture']} · Python {python['version']}",
        "", "Core capabilities",
        *(f"  {label} · {states[features[key]['status']]}" for key, label in names.items()),
        "", "Prerequisites and optional dependencies",
        f"  PyYAML · {status['required']['PyYAML']['status']} · core configuration",
    ]
    uses = {"textual": "Terminal workbench", "nmap": "Fixed isolated Lab TCP inventory",
            "tcpdump": "Managed passive capture", "tshark": "Offline PCAPNG and larger captures",
            "pymodbus": "Isolated Modbus diagnostics", "snap7": "Isolated Siemens diagnostics",
            "asyncua": "Isolated OPC UA diagnostics", "docker": "Optional isolated lab launcher",
            "openai": "Optional provider integration; local copilot is always available"}
    lines.extend(f"  {name} · {status['optional'][name]['status']} · {use}" for name, use in uses.items())
    legacy = sorted(name for name, item in status["optional"].items()
                    if item["status"] == "installed" and item["workbench_support"] == "unsupported")
    if legacy:
        lines.extend(("", "Installed but unsupported by the workbench", "  " + ", ".join(legacy)))
    lab = LAB_GUIDANCE.get(features["managed_nmap"]["status"])
    if lab:
        lines.extend(("", lab))
    lines.extend(("", "Operational restrictions",
                  "  Live target checks use only explicitly authorized TCP connections.",
                  "  Active industrial identification and application requests are unavailable.",
                  "  Legacy scanning, exploit, and credential workflows are disabled.",
                  "  Import approved captures or engineering diagnostics for protocol and identity evidence."))
    return "\n".join(lines)
