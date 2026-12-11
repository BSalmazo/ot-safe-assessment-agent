"""Public advisory research. Transport accepts public identifiers only."""
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from fcntl import LOCK_EX, flock
from enum import StrEnum
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from time import monotonic, time
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .local_evidence import read_regular_file
from .persistence import atomic_write_json

CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,10}")
MAX_BYTES = 6 * 1024 * 1024
CACHE_TTL = 24 * 3600
_UNSAFE_DISPLAY = re.compile(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")


class ResearchSource(StrEnum):
    NVD = "nvd"
    CVE = "cve"
    KEV = "kev"
    EPSS = "epss"
    PRODUCTCERT = "productcert"
    CISA_ICS = "cisa_ics"
    VENDOR = "vendor"


LIVE = {
    ResearchSource.NVD: "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={}",
    ResearchSource.CVE: "https://cveawg.mitre.org/api/cve/{}",
    ResearchSource.KEV: "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
    ResearchSource.EPSS: "https://api.first.org/data/v1/epss?cve={}",
}
IMPORT_HOSTS = {
    ResearchSource.PRODUCTCERT: {"cert-portal.siemens.com", "www.siemens.com"},
    ResearchSource.CISA_ICS: {"www.cisa.gov", "cisa.gov"},
    ResearchSource.VENDOR: {
        "support.industry.siemens.com", "docs.tia.siemens.cloud", "www.se.com",
        "www.rockwellautomation.com", "library.e.abb.com", "www.ia.omron.com", "www.mitsubishielectric.com",
    },
}


@dataclass(frozen=True)
class AdvisoryRecord:
    source: ResearchSource
    reference: str
    identifier: str
    cves: tuple[str, ...] = ()
    published: str = ""
    modified: str = ""
    summary: str = ""
    remediation: str = ""
    cvss: tuple[dict, ...] = ()
    applicability: tuple[str, ...] = ()
    epss: float | None = None
    status: str = "reference_only"


def clean_text(value, limit=1200):
    return " ".join(_UNSAFE_DISPLAY.sub(" ", str(value)).split())[:limit] if isinstance(value, (str, int, float)) else ""


def _text_rows(rows, field):
    return tuple(filter(None, (clean_text(row.get(field)) for row in rows[:32] if isinstance(row, dict))))


def _matches(candidate):
    if not isinstance(candidate, dict):
        return
    for item in candidate.get("cpeMatch", [])[:128]:
        if isinstance(item, dict):
            yield clean_text(item.get("criteria"), 260) + " " + " ".join(
                f"{key}={clean_text(item[key], 64)}" for key in
                ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")
                if key in item
            )
    for item in candidate.get("nodes", [])[:32]:
        if isinstance(item, dict):
            for match in item.get("cpeMatch", [])[:128]:
                if isinstance(match, dict):
                    yield clean_text(match.get("criteria"), 260) + " " + " ".join(
                        f"{key}={clean_text(match[key], 64)}" for key in
                        ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding")
                        if key in match
                    )


def _cvss_blocks(rows):
    results = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        for key, block in row.items():
            if key.lower().startswith("cvss") and isinstance(block, dict):
                results.append({name: block.get(name) for name in ("version", "baseScore", "vectorString")})
    return tuple(results[:12])


def normalize(source: ResearchSource, data: dict, reference: str, identifier: str = "") -> list[AdvisoryRecord]:
    if source is ResearchSource.NVD:
        records = []
        for entry in data.get("vulnerabilities", [])[:50]:
            item = entry["cve"]
            cve = item["id"]
            if not CVE.fullmatch(cve) or (identifier and cve != identifier):
                continue
            metrics = tuple(
                {key: block.get("cvssData", {}).get(key) for key in ("version", "baseScore", "vectorString")}
                for blocks in item.get("metrics", {}).values() for block in blocks[:4]
            )[:12]
            matches = tuple(match for config in item.get("configurations", [])[:24] for match in _matches(config))[:32]
            records.append(AdvisoryRecord(
                source, reference, cve, (cve,), clean_text(item.get("published")), clean_text(item.get("lastModified")),
                next(iter(_text_rows(item.get("descriptions", []), "value")), ""), cvss=metrics, applicability=matches,
                status="potential" if matches else "reference_only",
            ))
        return records
    if source is ResearchSource.CVE:
        meta = data["cveMetadata"]
        cve = meta["cveId"]
        if not CVE.fullmatch(cve) or (identifier and cve != identifier):
            return []
        cna = data.get("containers", {}).get("cna", {})
        affected = tuple(
            " ".join(filter(None, (
                clean_text(row.get("vendor"), 64), clean_text(row.get("product"), 96),
                clean_text(row.get("versions"), 260) if isinstance(row.get("versions"), str) else
                "; ".join(" ".join(filter(None, (clean_text(v.get("version"), 64), clean_text(v.get("status"), 32),
                                               clean_text(v.get("lessThan") or v.get("lessThanOrEqual"), 64))))
                          for v in row.get("versions", [])[:8] if isinstance(v, dict)),
            ))) for row in cna.get("affected", [])[:32] if isinstance(row, dict)
        )
        return [AdvisoryRecord(
            source, reference, cve, (cve,), clean_text(meta.get("datePublished")), clean_text(meta.get("dateUpdated")),
            next(iter(_text_rows(cna.get("descriptions", []), "value")), ""),
            next(iter(_text_rows(cna.get("solutions", []), "value")), ""),
            cvss=_cvss_blocks(cna.get("metrics", [])[:24]), applicability=affected,
            status="potential" if affected else "reference_only",
        )]
    if source is ResearchSource.KEV:
        return [AdvisoryRecord(source, reference, row["cveID"], (row["cveID"],), clean_text(row.get("dateAdded")),
                              clean_text(data.get("dateReleased")), clean_text(row.get("shortDescription")),
                              clean_text(row.get("requiredAction")))
                for row in data.get("vulnerabilities", []) if row.get("cveID") == identifier][:1]
    if source is ResearchSource.EPSS:
        return [AdvisoryRecord(source, reference, identifier, (identifier,), modified=clean_text(row.get("date")),
                               epss=score) for row in data.get("data", [])[:5] if row.get("cve") == identifier
                and 0 <= (score := float(row["epss"])) <= 1]
    document = data["document"]
    tracking = document["tracking"]
    vulnerabilities = data.get("vulnerabilities", [])[:128]
    if identifier and not any(row.get("cve") == identifier for row in vulnerabilities):
        return []
    product_tree = data.get("product_tree", {})
    products = {}
    pending = list(product_tree.get("branches", [])[:256])
    while pending and len(products) < 512:
        branch = pending.pop()
        item = branch.get("product", {})
        if item.get("product_id"):
            products[item["product_id"]] = clean_text(item.get("name"), 220)
        pending.extend(branch.get("branches", [])[:128])
        if len(pending) > 1024:
            raise ValueError("CSAF product tree exceeds limit")
    cves = tuple(dict.fromkeys(row["cve"] for row in vulnerabilities if CVE.fullmatch(row.get("cve", ""))))
    remediations = tuple(text for row in vulnerabilities for text in _text_rows(row.get("remediations", []), "details"))
    affected = tuple(dict.fromkeys(products.get(item, clean_text(item, 200)) for row in vulnerabilities
                                   for item in row.get("product_status", {}).get("known_affected", [])[:32]))[:32]
    return [AdvisoryRecord(
        source, reference, clean_text(tracking["id"], 100), cves, clean_text(tracking.get("initial_release_date")),
        clean_text(tracking.get("current_release_date")), clean_text(document.get("title")),
        clean_text(" ".join(remediations)),
        cvss=_cvss_blocks(score for row in vulnerabilities for score in row.get("scores", [])[:8]),
        applicability=affected, status="potential" if affected else "reference_only",
    )]


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _download(url: str) -> bytes:
    deadline = monotonic() + 10
    opener = build_opener(_NoRedirect())
    request = Request(url, headers={"Accept": "application/json", "User-Agent": "otsafe-research/2.0"})
    with opener.open(request, timeout=5) as response:
        chunks, size = [], 0
        while monotonic() < deadline:
            chunk = response.read1(min(65536, MAX_BYTES + 1 - size))
            if not chunk:
                return b"".join(chunks)
            chunks.append(chunk)
            size += len(chunk)
            if size > MAX_BYTES:
                break
    raise ValueError("research response exceeds budget")


class ResearchEngine:
    def __init__(self, cache: Path, fetch=_download, clock=time):
        self.cache = cache
        self.fetch = fetch
        self.clock = clock

    def lookup(self, source: ResearchSource, identifier: str, *, online: bool = False) -> dict:
        if not isinstance(source, ResearchSource) or not CVE.fullmatch(identifier):
            raise ValueError("Only a public CVE identifier is accepted.")
        key = self.cache / f"{source.value}-{identifier}.json"
        saved = self._cached(key)
        if saved is not None and 0 <= self.clock() - saved["cached_at"] <= CACHE_TTL:
            return dict(saved, availability="cached")
        if not online or source not in LIVE:
            return dict(saved or {"records": []}, availability="stale" if saved else
                        "import_required" if source not in LIVE else "offline")
        marker = self.cache / f"{source.value}-last.json"
        # Serialize rate decisions across requests and processes on the local cache.
        with self._source_lock(source):
            latest = self._cached(marker)
            if latest and self.clock() - latest["cached_at"] < 6:
                return dict(saved or {"records": []}, availability="rate_limited")
            atomic_write_json(marker, {"cached_at": self.clock()})
        url = LIVE[source].format(identifier)
        try:
            raw = self.fetch(url)
            if len(raw) > MAX_BYTES:
                raise ValueError("research response exceeds limit")
            records = normalize(source, json.loads(raw), url, identifier)
        except (URLError, OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
            return dict(saved or {"records": []}, availability="stale" if saved else "unavailable")
        result = {"cached_at": self.clock(), "records": [asdict(item) for item in records]}
        if source is ResearchSource.CVE and records:
            atomic_write_json(self.cache / f"official-{identifier}.json", {"cached_at": result["cached_at"],
                              "document": json.loads(raw)})
        atomic_write_json(key, result)
        return dict(result, availability="online" if records else "not_found")

    def cve_document(self, identifier: str, *, online: bool = False):
        context = self.lookup(ResearchSource.CVE, identifier, online=online)
        receipt = self._cached(self.cache / f"official-{identifier}.json")
        if receipt and receipt["cached_at"] == context.get("cached_at") and isinstance(receipt.get("document"), dict):
            return context["availability"], json.dumps(receipt["document"], sort_keys=True).encode()
        return context["availability"], None

    def import_csaf(self, source: ResearchSource, path: Path, reference: str) -> dict:
        parsed = urlsplit(reference)
        if (
            parsed.scheme != "https" or parsed.netloc not in IMPORT_HOSTS.get(source, set())
            or not parsed.path or parsed.fragment or parsed.query
        ):
            raise ValueError("Use an official HTTPS document reference for this source.")
        raw = read_regular_file(path, MAX_BYTES)
        records, = normalize(source, json.loads(raw), reference)
        result = {"cached_at": self.clock(), "sha256": sha256(raw).hexdigest(), "records": [asdict(records)]}
        with self._source_lock(source):
            for cve in records.cves:
                key = self.cache / f"{source.value}-{cve}.json"
                saved = self._cached(key) or {}
                history = [item for item in (saved.get("records") or ()) if isinstance(item, dict)]
                identity = records.identifier, records.reference
                records_for_cve = [
                    item for item in history if (item.get("identifier"), item.get("reference")) != identity
                ]
                primary, = result["records"]
                stored = {**primary, "document_sha256": result["sha256"]}
                atomic_write_json(key, {
                    "cached_at": result["cached_at"], "records": [stored, *records_for_cve[:31]],
                })
        return dict(result, availability="imported")

    @contextmanager
    def _source_lock(self, source):
        self.cache.mkdir(parents=True, mode=0o700, exist_ok=True)
        fd = os.open(self.cache / f"{source.value}.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "rb") as lock:
            flock(lock, LOCK_EX)
            yield

    @staticmethod
    def _cached(path: Path):
        try:
            value = json.loads(read_regular_file(path, MAX_BYTES))
            return value if isinstance(value, dict) and type(value.get("cached_at")) in {int, float} else None
        except (OSError, ValueError, RecursionError):
            return None
