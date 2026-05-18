from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, List


Condition = Callable[[Dict[str, Any]], bool]


@dataclass(frozen=True)
class Tactic:
    name: str
    phase: str
    description: str
    condition: Condition
    priority: int
    outputs: List[str]


def _has_ports(state: Dict[str, Any]) -> bool:
    return bool(state.get("ports"))


def _has_http(state: Dict[str, Any]) -> bool:
    ports = set(state.get("ports", []))
    services = state.get("services", {})
    service_names = {str(v.get("name", "")).lower() for v in services.values()}
    return bool(ports & {80, 443, 8080, 8000, 5000, 8443, 3000}) or any("http" in name for name in service_names)


def _has_ftp(state: Dict[str, Any]) -> bool:
    ports = set(state.get("ports", []))
    services = state.get("services", {})
    return 21 in ports or any(str(v.get("name", "")).lower() == "ftp" for v in services.values())


def _has_artifact_paths(state: Dict[str, Any]) -> bool:
    paths = state.get("http", {}).get("discovered_paths", [])
    return any(any(token in path.lower() for token in ("data", "capture", "download", "backup", "pcap", "log")) for path in paths)


def _has_credentials(state: Dict[str, Any]) -> bool:
    return bool(state.get("credentials"))


def _ctf_mode(state: Dict[str, Any]) -> bool:
    return bool(state.get("ctf_mode"))


def _has_ssh_and_credentials(state: Dict[str, Any]) -> bool:
    ports = set(state.get("ports", []))
    services = state.get("services", {})
    has_ssh = 22 in ports or any(str(v.get("name", "")).lower() == "ssh" for v in services.values())
    return has_ssh and _has_credentials(state)


def _has_smb(state: Dict[str, Any]) -> bool:
    ports = set(state.get("ports", []))
    services = state.get("services", {})
    return bool(ports & {139, 445}) or any(str(v.get("name", "")).lower() in {"smb", "microsoft-ds", "netbios-ssn"} for v in services.values())


def _has_ldap_or_kerberos(state: Dict[str, Any]) -> bool:
    ports = set(state.get("ports", []))
    services = state.get("services", {})
    names = {str(v.get("name", "")).lower() for v in services.values()}
    return bool(ports & {88, 389, 636, 3268, 3269}) or bool(names & {"kerberos", "ldap", "ldaps"})


def _has_ot_protocol(state: Dict[str, Any]) -> bool:
    ports = set(state.get("ports", []))
    services = state.get("services", {})
    names = " ".join(str(v.get("name", "")).lower() for v in services.values())
    return bool(ports & {102, 502, 1962, 2404, 4840, 9600, 20000, 44818, 47808}) or any(
        token in names for token in ("modbus", "s7", "bacnet", "dnp3", "opc", "ethernet-ip")
    )


TACTICS: List[Tactic] = [
    Tactic(
        name="preflight_connectivity",
        phase="connectivity",
        description="Validate target reachability and common open ports.",
        condition=lambda state: not state.get("connectivity"),
        priority=10,
        outputs=["ping_ok", "open_ports"],
    ),
    Tactic(
        name="nmap_service_fingerprint",
        phase="fingerprint",
        description="Use Nmap service/version detection against known open ports.",
        condition=_has_ports,
        priority=20,
        outputs=["services", "versions"],
    ),
    Tactic(
        name="http_recon",
        phase="enumeration",
        description="Map web pages, forms, links, and candidate artifact paths.",
        condition=_has_http,
        priority=30,
        outputs=["pages", "forms", "paths", "artifacts"],
    ),
    Tactic(
        name="ftp_anonymous_enum",
        phase="enumeration",
        description="Try FTP anonymous access and inspect text files for objectives.",
        condition=_has_ftp,
        priority=40,
        outputs=["anonymous_access", "files", "flags"],
    ),
    Tactic(
        name="smb_share_enum",
        phase="enumeration",
        description="Enumerate SMB shares and readable artifacts in controlled lab mode.",
        condition=_has_smb,
        priority=42,
        outputs=["shares", "readable_files", "credential_artifacts"],
    ),
    Tactic(
        name="ldap_ad_passive_enum",
        phase="enumeration",
        description="Identify LDAP/Kerberos/AD surfaces and plan authenticated passive enumeration.",
        condition=_has_ldap_or_kerberos,
        priority=43,
        outputs=["domain_hints", "identity_surface", "auth_requirements"],
    ),
    Tactic(
        name="ot_protocol_fingerprint",
        phase="ot_fingerprint",
        description="Fingerprint OT/ICS protocols only; no write/control actions by default.",
        condition=_has_ot_protocol,
        priority=44,
        outputs=["protocol", "vendor_hint", "safe_action"],
    ),
    Tactic(
        name="artifact_credential_extraction",
        phase="credential_access",
        description="Download candidate artifacts and extract cleartext credentials.",
        condition=lambda state: _has_http(state) and (_has_artifact_paths(state) or _has_ftp(state)),
        priority=50,
        outputs=["credentials"],
    ),
    Tactic(
        name="credential_reuse",
        phase="initial_access",
        description="Reuse discovered credentials against open services.",
        condition=_has_credentials,
        priority=60,
        outputs=["access"],
    ),
    Tactic(
        name="ssh_post_access_enumeration",
        phase="post_access",
        description="Use discovered SSH credentials for controlled local enumeration and proof discovery.",
        condition=_has_ssh_and_credentials,
        priority=65,
        outputs=["user_proof", "root_proof", "privilege_escalation_signal"],
    ),
    Tactic(
        name="flag_validation",
        phase="objective",
        description="Separate real flags from low-confidence candidates.",
        condition=lambda state: _ctf_mode(state) and bool(state.get("objectives")),
        priority=70,
        outputs=["flag_captured", "flag_candidate"],
    ),
]


def planned_tactics(state: Dict[str, Any]) -> List[Tactic]:
    return sorted([tactic for tactic in TACTICS if tactic.condition(state)], key=lambda tactic: tactic.priority)


def serialize_plan(plan: List[Tactic]) -> List[Dict[str, Any]]:
    return [
        {
            "name": tactic.name,
            "phase": tactic.phase,
            "description": tactic.description,
            "outputs": tactic.outputs,
            "priority": tactic.priority,
        }
        for tactic in plan
    ]
