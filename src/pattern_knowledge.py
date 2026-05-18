from __future__ import annotations

from typing import Any, Dict, List

# Derived from public CTF/web-security writeups and common methodology.
# These are decision hints, not target-specific solutions or exploit payloads.
ATTACK_PATTERNS: List[Dict[str, Any]] = [
    {
        "id": "source_comment_secret",
        "category": "information_disclosure",
        "signals": ["html comments", "view-source", "password hints", "internal paths"],
        "safe_next_steps": ["inspect comments", "fetch referenced same-host paths", "classify exposed artifacts"],
        "tools": ["curl", "internal_http_recon"],
    },
    {
        "id": "hidden_input_trust",
        "category": "client_side_trust",
        "signals": ["hidden input", "file", "to", "role", "admin", "redirect", "action"],
        "safe_next_steps": ["record tamperable fields", "check whether referenced files are public", "avoid state-changing submissions unless lab-approved"],
        "tools": ["internal_http_recon"],
    },
    {
        "id": "client_side_auth_logic",
        "category": "client_side_trust",
        "signals": ["external javascript", "inline javascript", "document.cookie", "window.location", "password check"],
        "safe_next_steps": ["fetch same-host javascript", "look for exposed client-side auth logic", "classify cookie/session weaknesses"],
        "tools": ["curl", "internal_http_recon"],
    },
    {
        "id": "cookie_tampering_signal",
        "category": "session_management",
        "signals": ["set-cookie", "missing HttpOnly", "missing Secure", "role-like cookie"],
        "safe_next_steps": ["record weak cookie attributes", "do not mutate sessions outside controlled lab mode"],
        "tools": ["curl", "browser devtools"],
    },
    {
        "id": "directory_listing_and_access_control",
        "category": "information_disclosure",
        "signals": ["Index of /", "Parent Directory", ".htaccess", ".htpasswd", "403 directory with 200 child"],
        "safe_next_steps": ["fetch listed same-host links", "check common access-control artifacts", "classify backup/source exposure"],
        "tools": ["curl", "feroxbuster", "ffuf"],
    },
    {
        "id": "backup_source_artifact",
        "category": "artifact_exposure",
        "signals": ["backup", "zip", "tar", "sql", "bak", "old", "source code", "config"],
        "safe_next_steps": ["download only in authorized lab", "extract credentials from text-like artifacts", "correlate with admin/service surfaces"],
        "tools": ["curl", "file", "strings"],
    },
    {
        "id": "path_traversal_lfi_signal",
        "category": "file_read",
        "signals": ["file parameter", "filename parameter", "path parameter", "include", "template", "download"],
        "safe_next_steps": ["identify file-reading endpoints", "use benign proof files in controlled lab", "avoid real sensitive file reads on public targets"],
        "tools": ["curl", "ffuf"],
    },
    {
        "id": "command_injection_signal",
        "category": "injection",
        "signals": ["command-like form", "ping", "lookup", "date", "cal", "diagnostic", "system tool"],
        "safe_next_steps": ["classify possible command surface", "use non-destructive validation only in lab", "prefer timeout-safe probes"],
        "tools": ["curl"],
    },
    {
        "id": "sql_error_and_tampering",
        "category": "injection",
        "signals": ["query parameters", "mysql error", "sql syntax", "row does not exist", "database error"],
        "safe_next_steps": ["record injectable-looking params", "use safe error-based probes only in lab", "consider sqlmap only with explicit authorization"],
        "tools": ["curl", "sqlmap"],
    },
    {
        "id": "hash_or_encoded_secret",
        "category": "credential_analysis",
        "signals": ["md5-looking hash", "sha-looking hash", "base64-looking token", "password file"],
        "safe_next_steps": ["classify hash type", "try offline cracking only with authorized lab data", "correlate recovered values with services"],
        "tools": ["hashid", "john", "hashcat"],
    },
    {
        "id": "legacy_cgi_null_byte_signal",
        "category": "legacy_web",
        "signals": ["cgi", "perl", "story/file parameter", "old server", "null byte historical pattern"],
        "safe_next_steps": ["record legacy CGI surface", "do not use destructive payloads", "test only controlled fixture paths"],
        "tools": ["curl"],
    },
]


def pattern_summary(limit: int = 12) -> List[Dict[str, Any]]:
    return [
        {
            "id": item["id"],
            "category": item["category"],
            "signals": item["signals"][:5],
            "safe_next_steps": item["safe_next_steps"][:3],
            "tools": item["tools"],
        }
        for item in ATTACK_PATTERNS[:limit]
    ]
