"""Operational acquisition semantics, using synthetic test inputs only."""
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from ipaddress import ip_address
import json
from pathlib import Path
import socket

import pytest

from src.adaptive_state import Question
from src.copilot import Copilot
from src.operational_advisories import correlate_cve_records
from src.operational_evidence import load_operational
from src.operator_cli import main
from src.report_exports import export_report

ROOT = Path(__file__).resolve().parents[1]
NETWORK = ROOT / "data/inventory_fixtures"
TARGET = ip_address("127.0.0.1")
NOW = datetime.now(UTC)


def artifact(root, name, data, fmt, channel, *, group=None, stamp=NOW, origin="operational"):
    raw = data if isinstance(data, bytes) else data.encode()
    (root / name).write_bytes(raw)
    return {"path": name, "format": fmt, "channel": channel, "acquisition": group or name.split(".", 1)[0],
            "acquired_at": stamp.isoformat(), "origin": origin, "sha256": sha256(raw).hexdigest()}


def bundle(root, sources, cves=(), *, target=TARGET):
    path = root / "manifest.json"
    path.write_text(json.dumps({"schema_version": 1, "target": str(target), "sources": sources, "cve_records": list(cves)}))
    return path


def asset(root, *, firmware="2.7.1", stamp=NOW):
    return artifact(root, "assets.csv", "ip_address,manufacturer,hardware_model,firmware\n"
                    f"{TARGET},Example Vendor,Process Controller,{firmware}\n"
                    "192.0.2.77,Out of Scope,Private Model,0.1\n",
                    "asset-csv", "asset_inventory", stamp=stamp)


def diagnostic(root, *, firmware="2.7.1", stamp=NOW, observed=None, origin="operational"):
    doc = {"schema_version": 1, "target": str(TARGET), "records": [
        {"fields": {"manufacturer": "Example Vendor", "hardware_model": "Process Controller", "firmware": firmware,
                    "encryption": "encrypted", "security_configuration": "Documented secure transport"},
         "reference": "redacted input label", "observed_at": (observed or stamp).isoformat(),
         "source": "simulated" if origin == "simulated" else "imported"},
    ]}
    return artifact(root, f"diagnostic-{origin}.json", json.dumps(doc), "industrial-json", "device_diagnostic",
                    stamp=stamp, origin=origin)


def cve(root, *, limit="2.8", version_type="custom", additional=None):
    product = {"vendor": "Example Vendor", "product": "Process Controller", "defaultStatus": "unaffected",
               "versions": [{"status": "affected", "version": "2.0", "lessThan": limit, "versionType": version_type}]}
    product.update(additional or {})
    path = root / "cve.json"
    path.write_text(json.dumps({"dataType": "CVE_RECORD", "dataVersion": "5.1",
                                "cveMetadata": {"cveId": "CVE-2099-11111", "state": "PUBLISHED"},
                                "containers": {"cna": {"affected": [product]}}}))
    return path


def test_manifest_provenance_collapses_same_capture_and_separates_simulated_identity(tmp_path):
    stamp = datetime(2025, 12, 30, tzinfo=UTC)
    sources = [asset(tmp_path), diagnostic(tmp_path)]
    for fmt in ("tshark", "zeek", "suricata"):
        sources.append(artifact(tmp_path, f"{fmt}.json", (NETWORK / f"{fmt}.json").read_bytes(),
                                fmt, "traffic_capture", group="one-capture", stamp=stamp))
    sources.append(diagnostic(tmp_path, firmware="0.1", origin="simulated"))
    result = load_operational(bundle(tmp_path, sources), TARGET, now=NOW)
    assert result.identity["firmware"]["quality"] == "independently_corroborated"
    assert result.identity["firmware"]["value"] == "2.7.1"
    assert result.data["simulated_identity"]["firmware"]["value"] == "0.1"
    assert all(row["recent_operational_acquisitions"] == 0 for row in result.data["protocols"])
    modbus = next(row for row in result.data["protocols"] if row["application"] == "modbus_tcp")
    assert len(modbus["references"]) == 3
    assert {row["acquisition"] for row in result.data["sources"] if row["reference"] in modbus["references"]} == {
        "one-capture"
    }
    assert "Out of Scope" not in repr(result)
    assert "redacted input label" not in repr(result)


def test_one_recent_capture_with_three_formats_counts_once(tmp_path):
    stamp = datetime(2025, 12, 30, tzinfo=UTC)
    sources = [artifact(tmp_path, f"{fmt}.json", (NETWORK / f"{fmt}.json").read_bytes(),
                        fmt, "traffic_capture", group="one-capture", stamp=stamp)
               for fmt in ("tshark", "zeek", "suricata")]
    evidence = load_operational(bundle(tmp_path, sources), TARGET, now=stamp + timedelta(days=1))
    row = next(item for item in evidence.data["protocols"] if item["application"] == "modbus_tcp")
    assert row["recent_operational_acquisitions"] == 1
    assert len(row["references"]) == 3


@pytest.mark.parametrize(("firmware", "condition", "expected"), [
    ("2.7.1", {}, "potentially_applicable"),
    ("2.8", {}, "excluded_version"),
    ("2.7.1", {"platforms": ["specific revision"]}, "insufficient_evidence"),
    ("2.7.1", {"versions": [{"version": "ambiguous vendor prose", "status": "affected"}]}, "insufficient_evidence"),
])
def test_local_cve_applicability(tmp_path, firmware, condition, expected):
    record = cve(tmp_path, additional=condition)
    evidence = load_operational(bundle(tmp_path, [asset(tmp_path, firmware=firmware)], [record.name]), TARGET, now=NOW)
    entry, = correlate_cve_records(evidence.advisory_inputs, evidence.identity)
    assert entry["disposition"] == expected
    assert entry["sha256"] == sha256(record.read_bytes()).hexdigest()


def test_stale_observation_survives_reexport_and_conflict_is_retained(tmp_path):
    old = NOW - timedelta(days=40)
    source = diagnostic(tmp_path, observed=old)
    evidence = load_operational(bundle(tmp_path, [source]), TARGET, now=NOW)
    assert evidence.identity["firmware"]["quality"] == "stale"
    assert evidence.identity["firmware"]["observations"][0]["observed_at"] == old.isoformat()
    result = load_operational(bundle(tmp_path, [asset(tmp_path, firmware="2.8"), source]), TARGET, now=NOW)
    assert result.identity["firmware"]["quality"] == "conflicting"
    assert result.identity["firmware"]["value"] is None


def test_verify_files_and_target_before_import(tmp_path):
    source = asset(tmp_path)
    with pytest.raises(ValueError, match="target-bound"):
        load_operational(bundle(tmp_path, [source], target=ip_address("192.0.2.22")), TARGET)
    with pytest.raises(ValueError, match="digest mismatch"):
        load_operational(bundle(tmp_path, [source | {"sha256": "0" * 64}]), TARGET)
    with pytest.raises(ValueError, match="duplicate acquisition"):
        load_operational(bundle(tmp_path, [source, source | {"acquisition": "other"}]), TARGET)
    with pytest.raises(ValueError, match="siblings"):
        load_operational(bundle(tmp_path, [source | {"path": "../assets.csv"}]), TARGET)


def test_offline_cli_report_and_copilot_for_operational_bundle(tmp_path, monkeypatch, capsys):
    record = cve(tmp_path)
    classic = artifact(tmp_path, "trace.pcap", (NETWORK / "synthetic.pcap").read_bytes(),
                       "pcap", "traffic_capture", origin="simulated")
    manifest = bundle(tmp_path, [asset(tmp_path), diagnostic(tmp_path), classic], [record.name])

    def no_network(*args, **kwargs):
        pytest.fail("Offline operational evidence contacted a network target")

    monkeypatch.setattr(socket, "socket", no_network)
    assert main(["--config", str(tmp_path / "config.json"), str(TARGET), "--offline",
                 "--evidence-bundle", str(manifest), "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["observations"] == [] and payload["confirmed_findings"] == []
    report = json.loads(Path(payload["report_path"]).read_text())
    assert report["identification"]["operational"]["captures"][0]["origin"] == "simulated"
    state = report["assessment_state"]
    assert "Corroborated" in Copilot().ask(state, Question.IDENTITY).explanation
    cve_answer = Copilot().ask(state, Question.ADVISORIES)
    assert "potentially applicable" in cve_answer.explanation and cve_answer.evidence_ids
    assert b"Operational acquisition receipts" in export_report(report, "html")[1]
    assert b"CVE-2099-11111" in export_report(report, "csv")[1]


def test_public_live_decline_happens_before_manifest_read(tmp_path, monkeypatch, capsys):
    def forbidden(*args, **kwargs):
        pytest.fail("A denied public request read local evidence or attempted network I/O")

    monkeypatch.setattr("src.target_assessment.load_operational", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    assert main(["--config", str(tmp_path / "config.json"), "1.1.1.1", "--allow-public",
                 "--format", "json", "--evidence-bundle", str(tmp_path / "missing.json")]) == 3
    assert "explicitly approve" in json.loads(capsys.readouterr().out)["reason"]
