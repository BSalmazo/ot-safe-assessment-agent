from __future__ import annotations

import json
import shutil
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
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


def _scan_dir(target: str) -> Path:
    path = Path("data/targets") / safe_target_name(target) / "scans"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _fetch_headers(url: str, timeout: int = 6) -> Dict[str, Any]:
    try:
        request = Request(url, headers={"User-Agent": "controlled-assessment-agent/0.2"}, method="GET")
        with urlopen(request, timeout=timeout) as response:
            body = response.read(4096).decode("utf-8", errors="replace")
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
    findings: List[Dict[str, Any]] = []
    root = base_url.rstrip("/")
    for path in SENSITIVE_PATHS:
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
        findings.append(_result("sensitive_path_exposed", True, url, evidence=f"HTTP {status} {path}", severity="high"))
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


def run_web_assessment(base_urls: List[str], target: str, include_nuclei: bool = False) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    seen = set()
    for base_url in base_urls:
        if not base_url.startswith(("http://", "https://")):
            continue
        for item in [
            *header_findings(base_url),
            *sensitive_path_findings(base_url),
            *run_whatweb(base_url, target),
            *(run_nuclei(base_url, target) if include_nuclei else []),
        ]:
            key = (item.get("objective_type"), item.get("source"), item.get("evidence"))
            if key in seen:
                continue
            findings.append(item)
            seen.add(key)
    return findings
