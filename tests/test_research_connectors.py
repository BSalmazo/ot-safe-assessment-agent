import json

import pytest

from src.research_connectors import ResearchEngine, ResearchSource, normalize


def test_research_public_identifier_and_offline_cache(tmp_path):
    hits = []
    def fetch(url):
        hits.append(url)
        return json.dumps({"data": [{"cve": "CVE-2024-12345", "epss": "0.12", "date": "2026-01-01"}]}).encode()

    engine = ResearchEngine(tmp_path, fetch=fetch)
    assert engine.lookup(ResearchSource.EPSS, "CVE-2024-12345")["availability"] == "offline"
    with pytest.raises(ValueError):
        engine.lookup(ResearchSource.EPSS, "127.0.0.1", online=True)
    assert engine.lookup(ResearchSource.EPSS, "CVE-2024-12345", online=True)["records"][0]["epss"] == .12
    assert engine.lookup(ResearchSource.EPSS, "CVE-2024-12346", online=True)["availability"] == "rate_limited"
    assert engine.lookup(ResearchSource.EPSS, "CVE-2024-12345")["availability"] == "cached"
    assert hits == ["https://api.first.org/data/v1/epss?cve=CVE-2024-12345"]


def test_csaf_import_potential_and_provenance(tmp_path):
    source = ResearchSource.PRODUCTCERT
    path = tmp_path / "advisory.json"
    path.write_text(json.dumps({
        "document": {"title": "Synthetic", "tracking": {"id": "SSA-000000", "initial_release_date": "2026-01-01"}},
        "product_tree": {"branches": [{"product": {"product_id": "p1", "name": "Synthetic firmware <2"}}]},
        "vulnerabilities": [{"cve": "CVE-2024-12345", "product_status": {"known_affected": ["p1"]}}],
    }))
    engine = ResearchEngine(tmp_path / "cache")
    result = engine.import_csaf(source, path, "https://cert-portal.siemens.com/example.json")
    assert result["sha256"]
    assert result["records"][0]["status"] == "potential"
    assert result["records"][0]["applicability"] == ("Synthetic firmware <2",)
    assert engine.lookup(source, "CVE-2024-12345")["availability"] == "cached"
    with pytest.raises(ValueError):
        engine.import_csaf(source, path, "https://cert-portal.siemens.com.example.invalid/")


def test_nvd_preserves_cvss_and_ranges():
    row, = normalize(ResearchSource.NVD, {"vulnerabilities": [{"cve": {
        "id": "CVE-2024-12345", "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.3}}]},
        "configurations": [{"nodes": [{"cpeMatch": [{"criteria": "cpe:test", "versionEndExcluding": "2"}]}]}],
    }}]}, "https://services.nvd.nist.gov/", "CVE-2024-12345")
    assert row.cvss[0]["baseScore"] == 7.3
    assert row.applicability == ("cpe:test versionEndExcluding=2",)
