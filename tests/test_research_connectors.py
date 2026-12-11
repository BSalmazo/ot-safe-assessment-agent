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


def test_kev_uses_cisa_maintained_mirror_without_target_data(tmp_path):
    def fetch(url):
        assert url == "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
        return json.dumps({"vulnerabilities": [
            {"cveID": "CVE-2024-12345", "requiredAction": "Review official guidance"},
            {"cveID": "CVE-2024-54321", "requiredAction": "Unrelated"},
        ]}).encode()

    result = ResearchEngine(tmp_path, fetch=fetch).lookup(ResearchSource.KEV, "CVE-2024-12345", online=True)
    assert result["availability"] == "online"
    record, = result["records"]
    assert record["identifier"] == "CVE-2024-12345" and record["status"] == "reference_only"


def test_csaf_cache_preserves_independent_documents_and_deduplicates_reimport(tmp_path):
    cve = "CVE-2024-12345"
    engine = ResearchEngine(tmp_path / "cache", clock=lambda: 100)
    for name in ("first", "second", "first"):
        document = tmp_path / (name + ".json")
        document.write_text(json.dumps({
            "document": {"title": "Synthetic\u001b[21m advisory", "tracking": {"id": name}},
            "vulnerabilities": [{"cve": cve}],
        }))
        engine.import_csaf(ResearchSource.VENDOR, document, "https://www.se.com/advisories/" + name)
    records = engine.lookup(ResearchSource.VENDOR, cve)["records"]
    assert [record["identifier"] for record in records] == ["first", "second"]
    assert all(len(record["document_sha256"]) == 64 for record in records)
    assert all("\x1b" not in record["summary"] for record in records)
