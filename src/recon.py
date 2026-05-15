from __future__ import annotations

import re
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse
from urllib.request import Request, urlopen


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
    "/dev",
    "/.git/HEAD",
]


class LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: Set[str] = set()
        self.forms: List[Dict[str, Any]] = []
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

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data.strip())

    @property
    def title(self) -> str:
        return " ".join(part for part in self.title_parts if part).strip()


def _fetch(url: str, timeout: int = 4) -> Dict[str, Any]:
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


def run_http_recon(base_urls: List[str]) -> Dict[str, Any]:
    pages: List[Dict[str, Any]] = []
    discovered_paths: Set[str] = set()

    for base_url in base_urls:
        for path in COMMON_WEB_PATHS:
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
                    parsed_path = urlparse(absolute).path or "/"
                    discovered_paths.add(parsed_path)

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
        "discovered_paths": sorted(discovered_paths)[:100],
    }
