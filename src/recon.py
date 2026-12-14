from __future__ import annotations

from .authorization import deny_legacy_network

import re
import shutil
import subprocess
import time
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse
from urllib.request import Request, urlopen

FETCH_TIMEOUT_SECONDS = 2
HTTP_RECON_BUDGET_SECONDS = 24
MAX_RECON_PATHS_PER_BASE = 14
MAX_JS_ASSETS_PER_BASE = 5

COMMON_WEB_PATHS = [
    "/",
    "/robots.txt",
    "/sitemap.xml",
    "/admin",
    "/admin/",
    "/login",
    "/login.php",
    "/dashboard",
    "/index.php",
    "/cdn-cgi/login",
    "/cdn-cgi/login/",
    "/upload",
    "/uploads",
    "/files",
    "/backup",
    "/backups/",
    "/dev",
    "/cgi-bin/",
    "/admin_area/",
    "/.htaccess",
    "/.htpasswd",
    "/.git/HEAD",
]


class LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: Set[str] = set()
        self.forms: List[Dict[str, Any]] = []
        self.comments: List[str] = []
        self._in_title = False
        self.title_parts: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        attrs_dict = {k: v for k, v in attrs}
        if tag == "title":
            self._in_title = True
        if tag in {"a", "link", "script", "img"}:
            value = attrs_dict.get("href") or attrs_dict.get("src")
            if value:
                self.links.add(value)
        if tag == "form":
            self.forms.append({"method": (attrs_dict.get("method") or "get").lower(), "action": attrs_dict.get("action") or ""})
            if attrs_dict.get("action"):
                self.links.add(attrs_dict["action"])

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data.strip())

    def handle_comment(self, data: str) -> None:
        self.comments.append(data.strip())

    @property
    def title(self) -> str:
        return " ".join(part for part in self.title_parts if part).strip()


def _fetch(url: str, timeout: int = FETCH_TIMEOUT_SECONDS) -> Dict[str, Any]:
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
                    "ot-ctf-agent/0.1",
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
            return {"ok": 200 <= status < 600, "status": status, "url": effective_url or url, "body": body[:200000]}
        except Exception as exc:
            return {"ok": False, "url": url, "reason": f"curl_error:{type(exc).__name__}: {exc}"}

    try:
        request = Request(url, headers={"User-Agent": "ot-ctf-agent/0.1"})
        with urlopen(request, timeout=timeout) as response:
            body = response.read(200000).decode("utf-8", errors="replace")
            return {"ok": True, "status": response.status, "url": response.geturl(), "body": body}
    except Exception as exc:
        return {"ok": False, "url": url, "reason": str(exc)}


def _same_host(base_url: str, candidate: str) -> bool:
    base = urlparse(base_url)
    parsed = urlparse(candidate)
    return not parsed.netloc or parsed.netloc == base.netloc


def _record_path(discovered_paths: Set[str], discovered_sources: List[Dict[str, str]], path: str, source: str, reason: str) -> None:
    if not path.startswith("/"):
        return
    if path.startswith("//"):
        return
    if len(path) > 180:
        return
    cleaned = path.split("#", 1)[0].strip()
    if not cleaned or cleaned == "/*":
        return
    if cleaned not in discovered_paths:
        discovered_sources.append({"path": cleaned, "source": source, "reason": reason})
    discovered_paths.add(cleaned)


def _extract_paths_from_text(body: str, source_url: str) -> List[Dict[str, str]]:
    paths: List[Dict[str, str]] = []
    seen = set()

    def add(path: str, reason: str) -> None:
        cleaned = path.strip().strip("\"'<>),;")
        if not cleaned.startswith("/") or cleaned in seen:
            return
        if re.search(r"\.(?:css|png|jpg|jpeg|gif|svg|ico|woff2?)$", cleaned, re.I):
            return
        seen.add(cleaned)
        paths.append({"path": cleaned, "source": source_url, "reason": reason})

    for match in re.finditer(r"(?im)^\s*(?:disallow|allow)\s*:\s*(/\S*)", body):
        add(match.group(1), "robots_directive")

    for match in re.finditer(r"<loc>\s*([^<]+)\s*</loc>", body, re.I):
        parsed = urlparse(match.group(1).strip())
        add(parsed.path or "/", "sitemap_loc")

    for match in re.finditer(r"(?<![A-Za-z0-9])(/[A-Za-z0-9._~!$&'()*+,;=:@%/-]+)", body):
        candidate = match.group(1)
        if any(token in candidate.lower() for token in ("admin", "api/", "rest/", "backup", "debug", "config", "internal", "ops", "status", "login", "user")):
            add(candidate, "text_reference")

    return paths


def _expanded_path_candidates(path: str) -> List[str]:
    lower_path = path.lower()
    if not path.endswith("/"):
        return []
    candidates: List[str] = []
    if "api/" in lower_path or "internal" in lower_path:
        candidates.extend(["users.json", "status.json", "config.json", "index.json"])
    if "debug" in lower_path:
        candidates.extend(["config.json", "status.json", "env.json"])
    if "backup" in lower_path:
        candidates.extend(["backup.json", "db-backup.json", "db-backup-2026-05.json"])
    if "vulnerable" in lower_path:
        candidates.extend(["cve-2021-41773-proof.txt", ".%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd", "..%2f..%2f..%2fetc%2fpasswd"])
    return [urljoin(path, candidate) for candidate in candidates]


def _is_js_asset(path: str) -> bool:
    parsed = urlparse(path)
    return parsed.path.lower().endswith(".js")


def _path_priority(path: str) -> int:
    lower_path = path.lower()
    priority_tokens = (
        "/rest/",
        "/api/",
        "login",
        "user",
        "admin",
        "backup",
        "debug",
        "config",
        "internal",
        "status",
        ".js",
    )
    for index, token in enumerate(priority_tokens):
        if token in lower_path:
            return index
    return len(priority_tokens)


def run_http_recon(base_urls: List[str]) -> Dict[str, Any]:
    pages: List[Dict[str, Any]] = []
    discovered_paths: Set[str] = set()
    discovered_sources: List[Dict[str, str]] = []
    deadline = time.monotonic() + HTTP_RECON_BUDGET_SECONDS

    for base_url in base_urls:
        queue = list(COMMON_WEB_PATHS)
        scanned: Set[str] = set()
        scanned_js: Set[str] = set()
        while queue:
            if time.monotonic() >= deadline or len(scanned) >= MAX_RECON_PATHS_PER_BASE:
                break
            path = queue.pop(0)
            if path in scanned:
                continue
            scanned.add(path)
            url = urljoin(base_url.rstrip("/") + "/", path.lstrip("/"))
            fetched = _fetch(url)
            if not fetched["ok"]:
                continue

            body = fetched["body"]
            parser = LinkParser()
            parser.feed(body)

            for link in parser.links:
                absolute = urljoin(fetched["url"], link)
                if _same_host(base_url, absolute):
                    parsed = urlparse(absolute)
                    parsed_path = parsed.path or "/"
                    if parsed.query:
                        parsed_path = f"{parsed_path}?{parsed.query}"
                    _record_path(discovered_paths, discovered_sources, parsed_path, fetched["url"], "html_link_or_form")

                    if _is_js_asset(parsed_path) and parsed_path not in scanned_js and len(scanned_js) < MAX_JS_ASSETS_PER_BASE:
                        scanned_js.add(parsed_path)
                        js_fetched = _fetch(absolute)
                        if js_fetched.get("ok"):
                            for item in _extract_paths_from_text(js_fetched.get("body", ""), js_fetched.get("url") or absolute):
                                _record_path(discovered_paths, discovered_sources, item["path"], item["source"], f"js_asset:{item['reason']}")

            for comment in parser.comments:
                for item in _extract_paths_from_text(comment, fetched["url"]):
                    _record_path(discovered_paths, discovered_sources, item["path"], item["source"], f"html_comment:{item['reason']}")

            for item in _extract_paths_from_text(body, fetched["url"]):
                _record_path(discovered_paths, discovered_sources, item["path"], item["source"], item["reason"])

            for item in sorted(discovered_sources, key=lambda entry: _path_priority(entry["path"])):
                if item["path"] not in scanned and item["path"] not in queue:
                    if _path_priority(item["path"]) <= 4:
                        queue.insert(0, item["path"])
                    else:
                        queue.append(item["path"])
                for expanded in _expanded_path_candidates(item["path"]):
                    if expanded not in discovered_paths:
                        _record_path(discovered_paths, discovered_sources, expanded, item["source"], f"expanded_from:{item['path']}")
                    if expanded not in scanned and expanded not in queue:
                        queue.append(expanded)

            interesting = fetched["status"] < 400 and not re.search(r"404|not found", body[:500], re.I)
            if interesting:
                pages.append(
                    {
                        "url": fetched["url"],
                        "status": fetched["status"],
                        "title": parser.title,
                        "forms": parser.forms,
                        "links_found": len(parser.links),
                    }
                )

    return {
        "pages": pages[:30],
        "discovered_paths": sorted(discovered_paths, key=_path_priority)[:120],
        "discovered_sources": discovered_sources[:100],
    }
