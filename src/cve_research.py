from __future__ import annotations

from .authorization import deny_legacy_network

import json
import re
import shutil
import subprocess
from datetime import datetime
from typing import Any, Dict, List
from urllib.parse import urlencode
from urllib.request import Request, urlopen


NOISY_PRODUCTS = {"cloudflare", "cloudflare http proxy"}


def _now() -> str:
    return datetime.utcnow().isoformat()


def _result(
    objective_type: str,
    source: str,
    evidence: str,
    reason: str | None = None,
    severity: str = "info",
    extra: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    item = {
        "asset_id": "research",
        "objective_type": objective_type,
        "success": True,
        "source": source,
        "evidence": evidence,
        "reason": reason,
        "severity": severity,
        "observed_at_utc": _now(),
    }
    if extra:
        item.update(extra)
    return item


def _clean(value: Any, limit: int = 220) -> str:
    return " ".join(str(value or "").split())[:limit]


def _severity_from_cvss(score: float | None) -> str:
    if score is None:
        return "info"
    if score >= 9:
        return "critical"
    if score >= 7:
        return "high"
    if score >= 4:
        return "medium"
    return "low"


def _cvss(cve: Dict[str, Any]) -> tuple[float | None, str | None]:
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        data = entries[0].get("cvssData") or {}
        score = data.get("baseScore")
        severity = entries[0].get("baseSeverity") or data.get("baseSeverity")
        try:
            return float(score), str(severity).lower() if severity else None
        except (TypeError, ValueError):
            return None, str(severity).lower() if severity else None
    return None, None


def _english_description(cve: Dict[str, Any]) -> str:
    for desc in cve.get("descriptions") or []:
        if desc.get("lang") == "en":
            return _clean(desc.get("value"), 320)
    return ""


def _nvd_lookup(query: str, limit: int = 5) -> List[Dict[str, Any]]:
    deny_legacy_network()
    params = urlencode({"keywordSearch": query, "resultsPerPage": str(limit)})
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?{params}"
    request = Request(url, headers={"User-Agent": "controlled-assessment-agent/0.3"})
    try:
        with urlopen(request, timeout=12) as response:
            data = json.loads(response.read(1_000_000).decode("utf-8", errors="replace"))
    except Exception:
        return []

    candidates: List[Dict[str, Any]] = []
    for item in data.get("vulnerabilities") or []:
        cve = item.get("cve") or {}
        cve_id = cve.get("id")
        if not cve_id:
            continue
        score, cvss_severity = _cvss(cve)
        raw_references = cve.get("references") or []
        if isinstance(raw_references, dict):
            raw_references = raw_references.get("referenceData") or []
        references = [ref.get("url") for ref in raw_references if isinstance(ref, dict) and ref.get("url")][:3]
        candidates.append(
            {
                "id": cve_id,
                "score": score,
                "severity": cvss_severity or _severity_from_cvss(score),
                "description": _english_description(cve),
                "references": references,
                "query": query,
            }
        )
    return candidates


def _searchsploit(query: str, limit: int = 5) -> List[Dict[str, str]]:
    deny_legacy_network()
    if not shutil.which("searchsploit"):
        return []
    try:
        result = subprocess.run(
            ["searchsploit", "--json", query],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    try:
        data = json.loads(result.stdout or "{}")
    except json.JSONDecodeError:
        return []
    exploits = []
    for item in (data.get("RESULTS_EXPLOIT") or [])[:limit]:
        title = item.get("Title")
        path = item.get("Path")
        if title:
            exploits.append({"title": _clean(title), "path": _clean(path)})
    return exploits


def _query_variants(query: str) -> List[str]:
    variants = [query]
    lower = query.lower()
    if "apache httpd" in lower:
        variants.append(re.sub("apache httpd", "Apache HTTP Server", query, flags=re.I))
    if "openssh" in lower:
        variants.append(re.sub(r"\s+\d[\w.+:-]*$", "", query).strip())
    if "wordpress" in lower:
        variants.append(re.sub(r"\s+\d[\w.+:-]*$", "", query).strip())
    product_only = re.sub(r"\s+\d[\w.+:-]*$", "", query).strip()
    if product_only and product_only != query:
        variants.append(product_only)

    deduped: List[str] = []
    for item in variants:
        if item and item not in deduped:
            deduped.append(item)
    return deduped[:3]


def _service_queries(services: Dict[str, Any]) -> List[str]:
    queries: List[str] = []
    for service in services.values():
        product = _clean(service.get("product"), 80)
        version = _clean(service.get("version"), 40)
        name = _clean(service.get("name"), 40)
        label = product or name
        if not label or label.lower() in NOISY_PRODUCTS:
            continue
        query = f"{label} {version}".strip()
        if len(query) >= 3 and query not in queries:
            queries.append(query)
    return queries


def _whatweb_queries(objectives: List[Dict[str, Any]]) -> List[str]:
    queries: List[str] = []
    for item in objectives:
        if item.get("objective_type") != "technology_fingerprint":
            continue
        evidence = str(item.get("evidence") or "")
        for name, value in re.findall(r"([A-Za-z][A-Za-z0-9+._ -]{1,40})\[([^\]]{1,60})\]", evidence):
            name = _clean(name, 40)
            value = _clean(value, 60)
            if not name or name.lower() in {"country", "ip", "title", "httpserver"}:
                continue
            if re.search(r"\d", value):
                query = f"{name} {value}"
                if query not in queries:
                    queries.append(query)
    return queries


def collect_research_queries(report: Dict[str, Any]) -> List[str]:
    runtime = report.get("runtime_context") or {}
    queries = [
        *_service_queries(runtime.get("services") or {}),
        *_whatweb_queries(report.get("objectives") or []),
    ]
    deduped: List[str] = []
    for query in queries:
        if query not in deduped:
            deduped.append(query)
    return deduped[:8]


def run_cve_research(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    for query in collect_research_queries(report):
        cve_candidates: List[Dict[str, Any]] = []
        for variant in _query_variants(query):
            cve_candidates = _nvd_lookup(variant, limit=4)
            if cve_candidates:
                break
        for cve in cve_candidates:
            evidence = f"{cve['id']} score={cve.get('score')} query={query}"
            findings.append(
                _result(
                    "cve_candidate",
                    source=f"https://nvd.nist.gov/vuln/detail/{cve['id']}",
                    evidence=evidence,
                    reason=cve.get("description"),
                    severity=str(cve.get("severity") or "info").lower(),
                    extra={"cve": cve["id"], "cvss_score": cve.get("score"), "references": cve.get("references", [])},
                )
            )
        for exploit in _searchsploit(query, limit=3):
            findings.append(
                _result(
                    "exploit_reference",
                    source="searchsploit",
                    evidence=f"{query}: {exploit['title']}",
                    reason=exploit.get("path"),
                    severity="info",
                )
            )
    return findings
