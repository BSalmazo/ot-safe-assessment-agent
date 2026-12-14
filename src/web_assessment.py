from __future__ import annotations

from .authorization import deny_legacy_network

import json
import re
import shutil
import subprocess
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse, urlunparse
from urllib.request import Request, urlopen

from .state import safe_target_name

FETCH_TIMEOUT_SECONDS = 2
WEB_ASSESSMENT_BUDGET_SECONDS = 20
MAX_EXPOSURE_PATHS = 8
MAX_PASSIVE_PATTERN_PATHS = 8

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
    "/backup.sql",
    "/backup.bak",
    "/backups/",
    "/admin_area/",
    "/cgi-bin/",
    "/.htaccess",
    "/.htpasswd",
    "/db.sql",
    "/phpinfo.php",
    "/server-status",
)

SENSITIVE_NAME_TOKENS = (
    "backup",
    "debug",
    "config",
    "internal",
    "secret",
    "token",
    "credential",
    "password",
    "admin",
    "vulnerable",
    "cgi-bin",
    "download",
    "file",
    "filename",
    "source",
    "old",
    "bak",
)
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
SQL_ERROR_TOKENS = (
    "you have an error in your sql syntax",
    "mysql error",
    "postgresql error",
    "sqlite error",
    "odbc sql",
    "ora-",
    "row \"\" does not exist",
    "database error",
)
HASH_RE = re.compile(r"(?<![a-fA-F0-9])(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})(?![a-fA-F0-9])")
BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{28,}={0,2}(?![A-Za-z0-9+/=])")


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


def _fetch_headers(url: str, timeout: int = FETCH_TIMEOUT_SECONDS) -> Dict[str, Any]:
    deny_legacy_network()
    curl_path = shutil.which("curl")
    if curl_path:
        try:
            completed = subprocess.run(
                [
                    curl_path,
                    "-k",
                    "-sS",
                    "-L",
                    "--max-time",
                    str(timeout),
                    "--connect-timeout",
                    "2",
                    "--range",
                    "0-200000",
                    "-A",
                    "controlled-assessment-agent/0.2",
                    "-D",
                    "-",
                    url,
                ],
                capture_output=True,
                timeout=timeout + 2,
            )
            raw = completed.stdout[:260000]
            if completed.returncode not in (0,):
                reason = completed.stderr.decode("utf-8", errors="replace").strip() or f"curl_exit:{completed.returncode}"
                return {"ok": False, "url": url, "reason": reason}

            delimiter = b"\r\n\r\n" if b"\r\n\r\n" in raw else b"\n\n"
            parts = raw.split(delimiter)
            body_bytes = parts[-1] if parts else b""
            header_blocks = [part for part in parts[:-1] if part.strip()]
            header_text = header_blocks[-1].decode("iso-8859-1", errors="replace") if header_blocks else ""
            body = body_bytes.decode("utf-8", errors="replace")
            lines = header_text.splitlines()
            status = 0
            headers: Dict[str, str] = {}
            if lines:
                match = re.search(r"\s(\d{3})(?:\s|$)", lines[0])
                if match:
                    status = int(match.group(1))
                for line in lines[1:]:
                    if ":" not in line:
                        continue
                    key, value = line.split(":", 1)
                    headers[key.strip().lower()] = value.strip()
            return {
                "ok": status > 0 and status < 600,
                "status": status,
                "url": url,
                "headers": headers,
                "body_prefix": body[:200000],
                "content_type": headers.get("content-type", ""),
            }
        except Exception as exc:
            return {"ok": False, "url": url, "reason": f"curl_error:{type(exc).__name__}: {exc}"}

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


def _deadline_exceeded(deadline: float | None) -> bool:
    return deadline is not None and time.monotonic() >= deadline


def _path_url(base_url: str, path: str) -> str:
    root = base_url.rstrip("/")
    if not path.startswith("/"):
        path = "/" + path
    return f"{root}{path}"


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

    for raw_cookie in headers.get("set-cookie", "").split(","):
        cookie = raw_cookie.strip()
        if not cookie or "=" not in cookie:
            continue
        cookie_name = cookie.split("=", 1)[0].strip()
        lower_cookie = cookie.lower()
        missing = []
        if "httponly" not in lower_cookie:
            missing.append("HttpOnly")
        if is_https and "secure" not in lower_cookie:
            missing.append("Secure")
        if missing:
            findings.append(
                _result(
                    "session_cookie_weakness",
                    True,
                    base_url,
                    evidence=f"{cookie_name} missing {'/'.join(missing)}",
                    reason="Cookie attributes can increase session theft/tampering risk.",
                    severity="medium" if cookie_name.lower() in {"session", "sid", "auth", "token"} else "low",
                )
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


def _path_priority(path: str) -> int:
    lower_path = path.lower()
    priority_tokens = (
        "backup",
        "db-",
        "debug",
        "config",
        "secret",
        "token",
        "internal",
        "users",
        "admin",
        "session",
        "vulnerable",
        "status",
    )
    for index, token in enumerate(priority_tokens):
        if token in lower_path:
            return index
    return len(priority_tokens)


def _body_sensitive_tokens(body: str) -> List[str]:
    lower_body = body.lower()
    return [token for token in SENSITIVE_BODY_TOKENS if token in lower_body]


def _looks_like_html_fallback(path: str, body: str, content_type: str) -> bool:
    lower_path = path.lower()
    lower_body = body[:5000].lower()
    lower_content_type = content_type.lower()
    extension_like = re.search(r"\.(?:zip|tar|gz|sql|bak|7z|rar|pcap|log|env|json)$", lower_path)
    if not extension_like:
        return False
    if "text/html" not in lower_content_type:
        return False
    return any(marker in lower_body for marker in ("<!doctype html", "<html", "<app-root", "<app-root>", "owasp juice shop"))


def _looks_like_unconfirmed_artifact_route(path: str, body: str, content_type: str) -> bool:
    lower_path = path.lower()
    lower_body = body[:5000].lower()
    lower_content_type = content_type.lower()
    if not any(token in lower_path for token in ("backup", "backups", "admin_area")):
        return False
    if "text/html" not in lower_content_type:
        return False
    if _body_sensitive_tokens(body):
        return False
    if "index of /" in lower_body and "parent directory" in lower_body:
        return False
    return any(marker in lower_body for marker in ("<!doctype html", "<html", "<app-root", "<app-root>", "owasp juice shop"))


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
    if any(token in body.lower() for token in SQL_ERROR_TOKENS):
        return "database error leakage; parameter tampering may be interesting", "medium"
    if "index of /" in body.lower() and "parent directory" in body.lower():
        return "directory listing exposed", "medium"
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


def passive_pattern_findings(base_url: str, extra_paths: List[str], deadline: float | None = None) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    candidate_paths = ["/", *extra_paths]
    seen_paths = set()

    for path in candidate_paths[:MAX_PASSIVE_PATTERN_PATHS]:
        if _deadline_exceeded(deadline):
            findings.append(
                _result(
                    "assessment_budget_exhausted",
                    True,
                    base_url,
                    evidence="passive_pattern_deadline_reached",
                    reason="Skipped remaining passive pattern probes to keep assessment bounded.",
                    severity="info",
                )
            )
            break
        if not path or path in seen_paths:
            continue
        seen_paths.add(path)
        url = _path_url(base_url, path)
        fetched = _fetch_headers(url, timeout=FETCH_TIMEOUT_SECONDS)
        if not fetched.get("ok") or int(fetched.get("status", 0)) >= 400:
            continue

        body = fetched.get("body_prefix", "")
        lower_body = body.lower()
        lower_path = path.lower()
        headers = fetched.get("headers") or {}
        content_type = str(headers.get("content-type") or "").lower()

        for comment in re.findall(r"<!--(.*?)-->", body, flags=re.S):
            comment_text = " ".join(comment.split())
            if re.search(r"password|secret|token|admin|backup|debug|internal|todo|fixme|/[-A-Za-z0-9_./]+", comment_text, re.I):
                findings.append(
                    _result(
                        "source_comment_disclosure",
                        True,
                        fetched.get("url") or url,
                        evidence=comment_text[:220],
                        reason="HTML comment contains security-relevant hints or internal paths.",
                        severity="medium",
                    )
                )
                break

        hidden_inputs = re.findall(r"<input\\b[^>]*type=[\"']?hidden[\"']?[^>]*>", body, flags=re.I)
        for hidden in hidden_inputs[:5]:
            name = re.search(r"\\bname=[\"']?([^\"'\\s>]+)", hidden, flags=re.I)
            value = re.search(r"\\bvalue=[\"']?([^\"'>\\s]+)", hidden, flags=re.I)
            field = name.group(1) if name else "hidden"
            val = value.group(1) if value else ""
            if re.search(r"file|filename|to|email|role|admin|auth|redirect|url|action|debug", f"{field} {val}", re.I):
                findings.append(
                    _result(
                        "client_side_trust_signal",
                        True,
                        fetched.get("url") or url,
                        evidence=f"hidden input {field}={val}"[:220],
                        reason="Hidden client-controlled field may influence server behavior if trusted.",
                        severity="medium",
                    )
                )
                break

        if "javascript" in content_type or lower_path.endswith(".js") or "<script" in lower_body:
            js_signals = []
            if "document.cookie" in lower_body:
                js_signals.append("document.cookie")
            if "window.location" in lower_body:
                js_signals.append("window.location")
            if re.search(r"password|passwd|secret|token|api[_-]?key", lower_body):
                js_signals.append("secret-like string")
            if js_signals:
                findings.append(
                    _result(
                        "client_side_logic_disclosure",
                        True,
                        fetched.get("url") or url,
                        evidence=", ".join(js_signals),
                        reason="Client-side JavaScript contains authentication, redirect, cookie, or secret-like logic.",
                        severity="medium",
                    )
                )

        if "?" in path:
            query = path.split("?", 1)[1]
            if re.search(r"(^|&)(id|user|uid|file|filename|path|page|include|template|download|story|month|search|q)=", query, re.I):
                findings.append(
                    _result(
                        "parameter_tampering_surface",
                        True,
                        fetched.get("url") or url,
                        evidence=query[:220],
                        reason="Parameter names resemble common SQLi/LFI/path-tampering surfaces.",
                        severity="medium",
                    )
                )

        if any(token in lower_body for token in SQL_ERROR_TOKENS):
            findings.append(
                _result(
                    "database_error_disclosure",
                    True,
                    fetched.get("url") or url,
                    evidence="database error text observed",
                    reason="Verbose database errors can guide injection or data-model discovery in authorized tests.",
                    severity="medium",
                )
            )

        hashes = HASH_RE.findall(body)
        if hashes:
            findings.append(
                _result(
                    "hash_artifact_discovered",
                    True,
                    fetched.get("url") or url,
                    evidence=f"hash-like values={len(hashes)} sample={hashes[0][:12]}...",
                    reason="Hash-like artifacts may be useful for offline credential analysis in controlled labs.",
                    severity="medium",
                )
            )

        b64 = [value for value in BASE64_RE.findall(body) if len(value) % 4 == 0]
        if b64 and any(token in lower_path for token in ("backup", "debug", "config", "token", "secret")):
            findings.append(
                _result(
                    "encoded_secret_candidate",
                    True,
                    fetched.get("url") or url,
                    evidence=f"base64-like values={len(b64)}",
                    reason="Encoded-looking values in sensitive paths may hide secrets or tokens.",
                    severity="medium",
                )
            )

    return findings


def exposure_findings(base_url: str, extra_paths: List[str], deadline: float | None = None) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    root = base_url.rstrip("/")
    paths = []
    for path in [*SENSITIVE_PATHS, *extra_paths]:
        if path not in paths and _looks_sensitive_path(path):
            paths.append(path)

    for path in sorted(paths, key=_path_priority)[:MAX_EXPOSURE_PATHS]:
        if _deadline_exceeded(deadline):
            findings.append(
                _result(
                    "assessment_budget_exhausted",
                    True,
                    base_url,
                    evidence="exposure_probe_deadline_reached",
                    reason="Skipped remaining exposure probes to keep assessment bounded.",
                    severity="info",
                )
            )
            break
        url = f"{root}{path}"
        fetched = _fetch_headers(url, timeout=FETCH_TIMEOUT_SECONDS)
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
        if _looks_like_html_fallback(path, body, content_type):
            continue
        if _looks_like_unconfirmed_artifact_route(path, body, content_type):
            continue
        reason, severity = _exposure_reason(path, body, content_type)
        objective_type = "sensitive_data_exposed" if severity in {"high", "medium"} else "sensitive_path_exposed"
        evidence = f"HTTP {status} {path}"
        if severity in {"high", "medium"} and _body_sensitive_tokens(body):
            evidence += " contains sensitive-looking keys"
        findings.append(_result(objective_type, True, url, evidence=evidence, reason=reason, severity=severity))
    return findings


def run_whatweb(base_url: str, target: str) -> List[Dict[str, Any]]:
    deny_legacy_network()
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
    deny_legacy_network()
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
    deadline = time.monotonic() + WEB_ASSESSMENT_BUDGET_SECONDS
    for base_url in base_urls:
        if _deadline_exceeded(deadline):
            findings.append(
                _result(
                    "assessment_budget_exhausted",
                    True,
                    base_url,
                    evidence="web_assessment_deadline_reached",
                    reason="Skipped remaining base URLs to keep assessment bounded.",
                    severity="info",
                )
            )
            break
        if not base_url.startswith(("http://", "https://")):
            continue

        batches = [
            header_findings(base_url),
            exposure_findings(base_url, extra_paths or [], deadline=deadline),
            passive_pattern_findings(base_url, extra_paths or [], deadline=deadline),
        ]
        if not _deadline_exceeded(deadline):
            batches.append(run_whatweb(base_url, target))
        if include_nuclei and not _deadline_exceeded(deadline):
            batches.append(run_nuclei(base_url, target))

        for batch in batches:
            for item in batch:
                key = canonical_finding_key(item)
                if key in seen:
                    continue
                item["canonical_source"] = canonical_source(str(item.get("source") or ""))
                findings.append(item)
                seen.add(key)
    return findings
