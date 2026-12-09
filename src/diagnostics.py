"""Inspect the current installation without importing optional modules or running tools."""
from dataclasses import asdict
from importlib.metadata import PackageNotFoundError, version
from importlib.util import find_spec
import platform
from shutil import which
import sys

from .capabilities import LEGACY_CAPABILITIES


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


def dependency_status() -> dict:
    system = platform.system()
    architecture = platform.machine().lower()
    platform_supported = system == "Linux" and architecture in {"x86_64", "amd64", "aarch64", "arm64"}
    python_supported = sys.version_info[:2] in {(3, 11), (3, 12)}
    required = {"PyYAML": _module("yaml", "PyYAML")}
    optional = {"openai": _module("openai", "openai"), "paramiko": _module("paramiko", "paramiko"), "textual": _module("textual", "textual")}
    for name in ("ping", "curl", "nmap", "whatweb", "nuclei", "searchsploit"):
        optional[name] = {"status": "installed" if which(name) else "missing"}
    for name in optional:
        optional[name]["workbench_support"] = "optional" if name in {"openai", "textual"} else "unsupported"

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
            "web_ui": {"status": "unavailable", "reason": "web_ui_planned"},
            "target_fixture_assessment": {"status": core},
            "target_tcp_connect": {"status": core, "requires_explicit_approval": True},
            "offline_inventory": {"status": core},
            "offline_banner_simulation": {"status": core},
            "operator_tui": {
                "status": "unsupported" if core == "unsupported" else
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
