from __future__ import annotations

from typing import Any, Dict, List

# Derived from public methodology repositories and writeups. These are decision
# hints and safe probes, not target-specific solutions or raw exploit payloads.
METHODOLOGY_PHASES: List[Dict[str, Any]] = [
    {
        "id": "pre_engagement_scope",
        "source_family": "PTES/WSTG",
        "goal": "Confirm target, authorization, constraints, rate limits, and allowed validation depth.",
        "agent_rule": "For public targets, stay passive/non-destructive unless lab/CTF mode or explicit authorization enables deeper validation.",
    },
    {
        "id": "intelligence_gathering",
        "source_family": "PTES/initstring/HackTricks",
        "goal": "Collect DNS, web metadata, exposed files, technology fingerprints, and service versions.",
        "agent_rule": "Normalize findings into evidence objects instead of dumping tool output.",
    },
    {
        "id": "threat_modeling",
        "source_family": "PTES/WSTG",
        "goal": "Turn signals into hypotheses: exposed artifact, auth weakness, injection surface, service reuse, or OT protocol exposure.",
        "agent_rule": "Prefer highest-signal, lowest-impact probes first.",
    },
    {
        "id": "vulnerability_analysis",
        "source_family": "WSTG/PayloadsAllTheThings/nuclei/HackTricks",
        "goal": "Map technologies and behaviors to known classes, CVEs, misconfigs, and template categories.",
        "agent_rule": "Use nuclei/searchsploit as correlation engines; active PoCs require controlled lab mode.",
    },
    {
        "id": "controlled_validation",
        "source_family": "CTF/PTES",
        "goal": "Prove risk with bounded evidence: credential reuse, benign file read, safe admin proof, or lab marker.",
        "agent_rule": "Stop before destructive actions unless the target is explicitly lab/CTF and the action is implemented as a safe module.",
    },
    {
        "id": "post_access_enumeration",
        "source_family": "InternalAllTheThings/HackTricks/PEASS",
        "goal": "After access, enumerate identity, privileges, reachable secrets, shares, and escalation signals.",
        "agent_rule": "Run only after access is proven and only with read-only commands/modules by default.",
    },
    {
        "id": "reporting_and_learning",
        "source_family": "PTES/WSTG",
        "goal": "Explain attack path, proof, impact, not-proven gaps, remediation, and update reusable memory.",
        "agent_rule": "Terminal output stays concise; raw details go to report/state files.",
    },
]

ATTACK_PATTERNS: List[Dict[str, Any]] = [
    {
        "id": "source_comment_secret",
        "domain": "web",
        "category": "information_disclosure",
        "sources": ["HackThisSite", "WSTG"],
        "signals": ["html comments", "view-source", "password hints", "internal paths", "metadata"],
        "safe_next_steps": ["inspect comments", "fetch referenced same-host paths", "classify exposed artifacts"],
        "tools": ["curl", "internal_http_recon"],
    },
    {
        "id": "hidden_input_trust",
        "domain": "web",
        "category": "client_side_trust",
        "sources": ["HackThisSite", "WSTG"],
        "signals": ["hidden input", "file", "to", "role", "admin", "redirect", "action"],
        "safe_next_steps": ["record tamperable fields", "check referenced files", "avoid state-changing submissions unless lab-approved"],
        "tools": ["internal_http_recon"],
    },
    {
        "id": "client_side_auth_logic",
        "domain": "web",
        "category": "client_side_trust",
        "sources": ["HackThisSite", "WSTG", "PayloadsAllTheThings"],
        "signals": ["external javascript", "inline javascript", "document.cookie", "window.location", "password check"],
        "safe_next_steps": ["fetch same-host javascript", "look for exposed auth logic", "classify cookie/session weaknesses"],
        "tools": ["curl", "internal_http_recon"],
    },
    {
        "id": "session_cookie_weakness",
        "domain": "web",
        "category": "session_management",
        "sources": ["WSTG", "PayloadsAllTheThings"],
        "signals": ["set-cookie", "missing HttpOnly", "missing Secure", "missing SameSite", "role-like cookie"],
        "safe_next_steps": ["record weak cookie attributes", "check auth/session findings", "do not mutate sessions outside lab mode"],
        "tools": ["curl", "browser devtools"],
    },
    {
        "id": "directory_listing_and_access_control",
        "domain": "web",
        "category": "information_disclosure",
        "sources": ["HackThisSite", "HackTricks"],
        "signals": ["Index of /", "Parent Directory", ".htaccess", ".htpasswd", "403 directory with 200 child"],
        "safe_next_steps": ["fetch listed same-host links", "check common access-control artifacts", "classify backup/source exposure"],
        "tools": ["curl", "feroxbuster", "ffuf"],
    },
    {
        "id": "backup_source_artifact",
        "domain": "web",
        "category": "artifact_exposure",
        "sources": ["HackThisSite", "PayloadsAllTheThings", "HackTricks"],
        "signals": ["backup", "zip", "tar", "sql", "bak", "old", "source code", "config"],
        "safe_next_steps": ["download only in authorized lab", "extract text credentials", "correlate with admin/service surfaces"],
        "tools": ["curl", "file", "strings"],
    },
    {
        "id": "path_traversal_lfi_signal",
        "domain": "web",
        "category": "file_read",
        "sources": ["PayloadsAllTheThings", "WSTG", "HackTricks"],
        "signals": ["file parameter", "filename parameter", "path parameter", "include", "template", "download"],
        "safe_next_steps": ["identify file-reading endpoints", "use benign proof files in lab", "avoid real sensitive file reads on public targets"],
        "tools": ["curl", "ffuf"],
    },
    {
        "id": "command_injection_signal",
        "domain": "web",
        "category": "injection",
        "sources": ["PayloadsAllTheThings", "WSTG", "HackThisSite"],
        "signals": ["ping", "lookup", "date", "cal", "diagnostic", "system tool", "command-like form"],
        "safe_next_steps": ["classify possible command surface", "use non-destructive validation only in lab", "prefer timeout-safe probes"],
        "tools": ["curl"],
    },
    {
        "id": "sql_error_and_tampering",
        "domain": "web",
        "category": "injection",
        "sources": ["WSTG", "PayloadsAllTheThings", "HackTricks"],
        "signals": ["query parameters", "mysql error", "sql syntax", "row does not exist", "database error"],
        "safe_next_steps": ["record injectable-looking params", "use safe error-based probes only in lab", "consider sqlmap only with explicit authorization"],
        "tools": ["curl", "sqlmap"],
    },
    {
        "id": "xss_input_reflection_signal",
        "domain": "web",
        "category": "injection",
        "sources": ["WSTG", "PayloadsAllTheThings", "nuclei-templates"],
        "signals": ["reflected parameter", "search field", "comment field", "HTML context", "missing CSP"],
        "safe_next_steps": ["record reflection surfaces", "prefer passive CSP/header evidence", "active proof requires lab mode"],
        "tools": ["curl", "nuclei"],
    },
    {
        "id": "ssrf_url_fetch_surface",
        "domain": "web",
        "category": "server_side_request",
        "sources": ["PayloadsAllTheThings", "HackTricks", "WSTG"],
        "signals": ["url parameter", "webhook", "callback", "import", "fetch", "avatar", "image_url"],
        "safe_next_steps": ["record URL-fetching parameters", "do not hit metadata/internal addresses", "use controlled collaborator only when authorized"],
        "tools": ["curl", "interactsh-client"],
    },
    {
        "id": "idor_authorization_surface",
        "domain": "web",
        "category": "authorization",
        "sources": ["WSTG", "PayloadsAllTheThings", "HackTricks"],
        "signals": ["numeric id", "uuid", "account", "invoice", "download", "profile", "object id"],
        "safe_next_steps": ["record object-reference surfaces", "avoid cross-user data access outside lab", "validate with owned test accounts only"],
        "tools": ["curl", "browser"],
    },
    {
        "id": "file_upload_surface",
        "domain": "web",
        "category": "upload",
        "sources": ["WSTG", "PayloadsAllTheThings", "HackTricks"],
        "signals": ["multipart form", "upload", "avatar", "attachment", "import"],
        "safe_next_steps": ["record upload surface", "test extension/content handling only in lab", "avoid webshell payloads by default"],
        "tools": ["curl", "browser"],
    },
    {
        "id": "cors_or_header_misconfig",
        "domain": "web",
        "category": "misconfiguration",
        "sources": ["WSTG", "PayloadsAllTheThings", "nuclei-templates"],
        "signals": ["access-control-allow-origin", "wildcard origin", "credentials true", "missing security headers"],
        "safe_next_steps": ["record response headers", "classify impact with auth context", "do not attempt cross-origin data theft"],
        "tools": ["curl", "nuclei"],
    },
    {
        "id": "jwt_token_signal",
        "domain": "web",
        "category": "authentication",
        "sources": ["PayloadsAllTheThings", "HackTricks"],
        "signals": ["jwt", "authorization bearer", "alg", "kid", "jwk"],
        "safe_next_steps": ["decode header/body locally", "check expiry/algorithm hints", "avoid token forgery outside lab"],
        "tools": ["jwt_tool", "python"],
    },
    {
        "id": "hash_or_encoded_secret",
        "domain": "credential",
        "category": "credential_analysis",
        "sources": ["HackThisSite", "PayloadsAllTheThings", "InternalAllTheThings"],
        "signals": ["md5-looking hash", "sha-looking hash", "base64-looking token", "password file"],
        "safe_next_steps": ["classify hash type", "offline cracking only with authorized lab data", "correlate recovered values with services"],
        "tools": ["hashid", "john", "hashcat"],
    },
    {
        "id": "nuclei_template_correlation",
        "domain": "vulnerability_detection",
        "category": "template_correlation",
        "sources": ["nuclei", "nuclei-templates"],
        "signals": ["technology fingerprint", "known panel", "CVE", "exposure", "misconfiguration"],
        "safe_next_steps": ["select low-rate relevant templates", "write raw output to scan files", "promote only confirmed matches"],
        "tools": ["nuclei"],
    },
    {
        "id": "smb_share_exposure",
        "domain": "internal",
        "category": "smb_enumeration",
        "sources": ["InternalAllTheThings", "HackTricks", "initstring"],
        "signals": ["port 445", "smb", "netbios", "readable share", "guest access"],
        "safe_next_steps": ["list shares", "record readable paths", "extract credentials from text artifacts in lab"],
        "tools": ["smbclient", "smbmap", "enum4linux"],
    },
    {
        "id": "active_directory_identity_surface",
        "domain": "internal",
        "category": "active_directory",
        "sources": ["InternalAllTheThings", "HackTricks"],
        "signals": ["kerberos", "ldap", "domain controller", "ADCS", "users/groups"],
        "safe_next_steps": ["enumerate domain metadata with creds", "avoid password spraying by default", "map privileges and certificate services"],
        "tools": ["ldapsearch", "bloodhound-python", "certipy", "crackmapexec/netexec"],
    },
    {
        "id": "ssh_or_service_credential_reuse",
        "domain": "access",
        "category": "initial_access",
        "sources": ["initstring", "HackTricks", "CTF writeups"],
        "signals": ["credential_found", "ssh open", "ftp open", "admin login", "reuse candidate"],
        "safe_next_steps": ["try one bounded credential validation in lab/CTF", "if access proven, run read-only post-access enum"],
        "tools": ["ssh", "ftp", "paramiko"],
    },
    {
        "id": "linux_post_access_enum",
        "domain": "post_access",
        "category": "privilege_escalation",
        "sources": ["HackTricks", "InternalAllTheThings", "PEASS"],
        "signals": ["shell/access proven", "sudo", "suid", "capabilities", "cron", "writable path"],
        "safe_next_steps": ["run read-only identity/privilege checks", "map GTFOBins-like hints", "avoid destructive escalation"],
        "tools": ["linpeas", "find", "sudo -l", "getcap"],
    },
    {
        "id": "windows_post_access_enum",
        "domain": "post_access",
        "category": "privilege_escalation",
        "sources": ["HackTricks", "InternalAllTheThings", "LOLBAS"],
        "signals": ["winrm/smb access", "whoami /priv", "service misconfig", "stored creds"],
        "safe_next_steps": ["run read-only identity/privilege checks", "map LOLBAS-like hints", "avoid destructive escalation"],
        "tools": ["winpeas", "netexec", "whoami"],
    },
    {
        "id": "ot_modbus_fingerprint",
        "domain": "ot_ics",
        "category": "protocol_fingerprint",
        "sources": ["awesome-industrial-protocols", "ICS-Pentesting-Tools", "ICS-Security-Tools"],
        "signals": ["port 502", "modbus", "unit id", "holding registers"],
        "safe_next_steps": ["fingerprint only", "read-only identification in lab", "never write coils/registers by default"],
        "tools": ["modscan", "nmap modbus scripts", "mbtget"],
    },
    {
        "id": "ot_s7_fingerprint",
        "domain": "ot_ics",
        "category": "protocol_fingerprint",
        "sources": ["awesome-industrial-protocols", "ICS-Pentesting-Tools", "ICS-Security-Tools"],
        "signals": ["port 102", "s7", "siemens", "plc"],
        "safe_next_steps": ["fingerprint only", "collect device identity in lab", "avoid stop/start/download operations"],
        "tools": ["s7scan", "plcscan", "nmap s7 scripts"],
    },
    {
        "id": "ot_bacnet_dnp3_opcua_fingerprint",
        "domain": "ot_ics",
        "category": "protocol_fingerprint",
        "sources": ["awesome-industrial-protocols", "awesome-ics-writeups", "ICS-Security-Tools"],
        "signals": ["bacnet 47808", "dnp3 20000", "opc ua 4840", "ethernet/ip 44818"],
        "safe_next_steps": ["fingerprint only", "record vendor/protocol exposure", "active operations require explicit lab policy"],
        "tools": ["bacnet tools", "dnp3 tools", "opcua-client", "nmap scripts"],
    },
]

TOOL_DECISION_HINTS: Dict[str, Dict[str, Any]] = {
    "nmap": {"use_when": ["unknown services", "open ports"], "caution": "Avoid aggressive script sets on OT unless lab policy allows."},
    "httpx": {"use_when": ["many web ports", "need titles/status"], "caution": "Low-rate probing only."},
    "ffuf": {"use_when": ["web content discovery", "wordlist available"], "caution": "Throttle on public targets."},
    "feroxbuster": {"use_when": ["recursive web discovery"], "caution": "Can be noisy; prefer lab/CTF."},
    "nuclei": {"use_when": ["known technologies", "template correlation"], "caution": "Use relevant low-rate templates; avoid full scans by default."},
    "searchsploit": {"use_when": ["product/version/CVE discovered"], "caution": "Review PoCs; do not execute blindly."},
    "smbclient": {"use_when": ["445/tcp open"], "caution": "List/read only by default."},
    "ldapsearch": {"use_when": ["389/636 open", "AD suspected"], "caution": "Authenticated enum preferred; no spraying by default."},
    "linpeas": {"use_when": ["linux shell/access proven"], "caution": "Read-only enum; review output before escalation."},
    "plcscan": {"use_when": ["OT PLC protocol suspected"], "caution": "Fingerprint-only unless lab policy explicitly allows active operations."},
}

OT_PORT_HINTS: Dict[int, Dict[str, str]] = {
    102: {"protocol": "Siemens S7", "safe_action": "fingerprint_only"},
    502: {"protocol": "Modbus/TCP", "safe_action": "fingerprint_only"},
    20000: {"protocol": "DNP3", "safe_action": "fingerprint_only"},
    44818: {"protocol": "EtherNet/IP", "safe_action": "fingerprint_only"},
    47808: {"protocol": "BACnet", "safe_action": "fingerprint_only"},
    4840: {"protocol": "OPC UA", "safe_action": "fingerprint_only"},
    1962: {"protocol": "PCWorx", "safe_action": "fingerprint_only"},
    2404: {"protocol": "IEC 60870-5-104", "safe_action": "fingerprint_only"},
    9600: {"protocol": "OMRON FINS", "safe_action": "fingerprint_only"},
}


def pattern_summary(limit: int = 32) -> List[Dict[str, Any]]:
    return [
        {
            "id": item["id"],
            "domain": item["domain"],
            "category": item["category"],
            "signals": item["signals"][:6],
            "safe_next_steps": item["safe_next_steps"][:3],
            "tools": item["tools"],
        }
        for item in ATTACK_PATTERNS[:limit]
    ]


def methodology_summary() -> List[Dict[str, str]]:
    return [
        {
            "id": item["id"],
            "source_family": item["source_family"],
            "goal": item["goal"],
            "agent_rule": item["agent_rule"],
        }
        for item in METHODOLOGY_PHASES
    ]


def tool_hints() -> Dict[str, Dict[str, Any]]:
    return TOOL_DECISION_HINTS


def ot_port_hints(open_ports: List[int]) -> List[Dict[str, Any]]:
    return [{"port": port, **OT_PORT_HINTS[port]} for port in open_ports if port in OT_PORT_HINTS]
