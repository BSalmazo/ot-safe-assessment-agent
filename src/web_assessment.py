from __future__ import annotations

import json
import shutil
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse, urlunparse
from urllib.request import Request, urlopen

from state import safe_target_name

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS is missing; browsers may allow downgrade/SSL-stripping scenarios.",
    "content-security-policy": "CSP is missing; XSS impact may be higher if injection exists.",
    "x-frame-options": "Clickjacking protection header is missing.",
    "x-content-type-options": "MIME sniffing protection header is missing.",
    "referrer-policy": "Referrer policy is missing; URLs may leak via Referer headers.",
}

SENSITIVE_PATHS = (
    "/.env",
    "/.git/HEAD",
    "/backup.zip",
    "/backup.tar.gz",
    "/db.sql",
    "/phpinfo.php",
    "/server-status",
)

SENSITIVE_NAME_TOKENS = ("backup", "debug", "config", "internal", "secret", "token", "credential", "password", "admin", "vulnerable")
SENSITIVE_BODY_TOKENS = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "database_user",
    "database_password",
    "jwt_secret",
    "internal_api_token",
)


def _now() -> str:
    return datetime.utcnow().isoformat()


def _result(
    objective_type: str,
    success: bool,
    source: str,
    evidence: str | None = None,
    reason: str | None = None,
    severity: str = "info",
) -> Dict[str, Any]:
    return {
        "asset_id": "web-target",
        "objective_type": objective_type,
        "success": success,
        "source": source,
        "evidence": evidence,
        "reason": reason,
        "severity": severity,
        "observed_at_utc": _now(),
    }


def canonical_source(url: str) -> str:
    parsed = urlparse(url)
    if not parsed.netloc:
        return url
    host = parsed.hostname or parsed.netloc
    path = parsed.path or "/"
    return urlunparse(("https", host, path, "", "", ""))


def canonical_finding_key(item: Dict[str, Any]) -> tuple[str, str, str]:
    source = canonical_source(str(item.get("source") or ""))
    evidence = str(item.get("evidence") or "")
    evidence = evidence.replace("HTTP 200 ", "")
    return (str(item.get("objective_type") or ""), source, evidence)


def _scan_dir(target: str) -> Path:
    path = Path("data/targets") / safe_target_name(target) / "scans"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _fetch_headers(url: str, timeout: int = 6) -> Dict[str, Any]:
    try:
        request = Request(url, headers={"User-Agent": "controlled-assessment-agent/0.2"}, method="GET")
        with urlopen(request, timeout=timeout) as response:
            body = response.read(65536).decode("utf-8", errors="replace")
            return {
                "ok": True,
                "status": response.status,
                "url": response.geturl(),
                "headers": {k.lower(): v for k, v in response.headers.items()},
                "body_prefix": body,
            }
    except HTTPError as exc:
        return {"ok": True, "status": exc.code, "url": url, "headers": {k.lower(): v for k, v in exc.headers.items()}, "body_prefix": ""}
    except (TimeoutError, URLError, OSError) as exc:
        return {"ok": False, "url": url, "reason": str(exc)}


def header_findings(base_url: str) -> List[Dict[str, Any]]:
    fetched = _fetch_headers(base_url)
    if not fetched.get("ok"):
        return [_result("web_probe_failed", False, base_url, reason=fetched.get("reason"), severity="info")]

    headers = fetched.get("headers", {})
    findings: List[Dict[str, Any]] = []
    parsed = urlparse(fetched.get("url") or base_url)
    is_https = parsed.scheme == "https"

    if headers.get("server"):
        findings.append(_result("technology_disclosure", True, base_url, evidence=f"server:{headers['server']}", severity="info"))
    if headers.get("x-powered-by"):
        findings.append(
            _result("technology_disclosure", True, base_url, evidence=f"x-powered-by:{headers['x-powered-by']}", severity="low")
        )

    for header, description in SECURITY_HEADERS.items():
        if header == "strict-transport-security" and not is_https:
            continue
        if header not in headers:
            findings.append(_result("security_header_missing", True, base_url, evidence=header, reason=description, severity="low"))

    return findings


def sensitive_path_findings(base_url: str) -> List[Dict[str, Any]]:
    return exposure_findings(base_url, [])


def _looks_sensitive_path(path: str) -> bool:
    lower_path = path.lower()
    return path in SENSITIVE_PATHS or any(token in lower_path for token in SENSITIVE_NAME_TOKENS)


def _body_sensitive_tokens(body: str) -> List[str]:
    lower_body = body.lower()
    return [token for token in SENSITIVE_BODY_TOKENS if token in lower_body]


def _exposure_reason(path: str, body: str, content_type: str = "") -> tuple[str, str]:
    lower_path = path.lower()
    lower_content_type = content_type.lower()
    tokens = _body_sensitive_tokens(body)
    if "cve-2021-41773" in body.lower() or "apache httpd" in body.lower():
        return "CVE lab fingerprint exposed: Apache httpd 2.4.49 / CVE-2021-41773", "high"
    if "admin" in lower_path and "text/html" in lower_content_type:
        return "admin surface discovered", "info"
    if "phpinfo()" in body.lower() or "php version" in body.lower():
        return "phpinfo exposure", "high"
    if tokens:
        return f"sensitive content tokens: {', '.join(tokens[:5])}", "high"
    if "backup" in lower_path:
        return "backup-like path exposed", "medium"
    if "debug" in lower_path or "config" in lower_path:
        return "debug/config path exposed", "medium"
    if "internal" in lower_path:
        return "internal-looking endpoint exposed", "medium"
    if "admin" in lower_path:
        return "admin surface discovered", "info"
    return "sensitive-looking path exposed", "low"


def exposure_findings(base_url: str, extra_paths: List[str]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    root = base_url.rstrip("/")
    paths = []
    for path in [*SENSITIVE_PATHS, *extra_paths]:
        if path not in paths and _looks_sensitive_path(path):
            paths.append(path)

    for path in paths:
        url = f"{root}{path}"
        fetched = _fetch_headers(url, timeout=4)
        if not fetched.get("ok"):
            continue
        status = int(fetched.get("status", 0))
        body = fetched.get("body_prefix", "")
        if status >= 400:
            continue
        if path == "/.git/HEAD" and "ref:" not in body:
            continue
        if path == "/.env" and "=" not in body:
            continue
        content_type = str((fetched.get("headers") or {}).get("content-type") or "")
        reason, severity = _exposure_reason(path, body, content_type)
        objective_type = "sensitive_data_exposed" if severity in {"high", "medium"} else "sensitive_path_exposed"
        evidence = f"HTTP {status} {path}"
        if severity in {"high", "medium"} and _body_sensitive_tokens(body):
            evidence += " contains sensitive-looking keys"
        findings.append(_result(objective_type, True, url, evidence=evidence, reason=reason, severity=severity))
    return findings


def run_whatweb(base_url: str, target: str) -> List[Dict[str, Any]]:
    if not shutil.which("whatweb"):
        return []
    out_path = _scan_dir(target) / "whatweb.txt"
    try:
        result = subprocess.run(
            ["whatweb", "--color=never", "--no-errors", base_url],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=45,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    out_path.write_text(result.stdout + result.stderr, encoding="utf-8")
    if result.stdout.strip():
        return [_result("technology_fingerprint", True, base_url, evidence=result.stdout.strip()[:1000], severity="info")]
    return []


def run_nuclei(base_url: str, target: str) -> List[Dict[str, Any]]:
    if not shutil.which("nuclei"):
        return []
    out_path = _scan_dir(target) / "nuclei.jsonl"
    cmd = [
        "nuclei",
        "-u",
        base_url,
        "-jsonl",
        "-silent",
        "-severity",
        "low,medium,high,critical",
        "-rate-limit",
        "5",
        "-timeout",
        "5",
    ]
    try:
        result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=180, check=False)
    except (OSError, subprocess.SubprocessError):
        return []
    out_path.write_text(result.stdout + ("\n# STDERR\n" + result.stderr if result.stderr else ""), encoding="utf-8")

    findings: List[Dict[str, Any]] = []
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = item.get("info", {})
        severity = str(info.get("severity") or "info")
        name = info.get("name") or item.get("template-id") or "nuclei finding"
        matched = item.get("matched-at") or item.get("host") or base_url
        evidence = f"{severity}: {name}"
        findings.append(_result("vulnerability_signal", True, matched, evidence=evidence, severity=severity))
    return findings


def run_web_assessment(
    base_urls: List[str],
    target: str,
    include_nuclei: bool = False,
    extra_paths: List[str] | None = None,
) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    seen = set()
    for base_url in base_urls:
        if not base_url.startswith(("http://", "https://")):
            continue
        for item in [
            *header_findings(base_url),
            *exposure_findings(base_url, extra_paths or []),
            *run_whatweb(base_url, target),
            *(run_nuclei(base_url, target) if include_nuclei else []),
        ]:
            key = canonical_finding_key(item)
            if key in seen:
                continue
            item["canonical_source"] = canonical_source(str(item.get("source") or ""))
            findings.append(item)
            seen.add(key)
    return findings
