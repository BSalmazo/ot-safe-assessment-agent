from dataclasses import replace
from ipaddress import ip_address
import json
from pathlib import Path
import socket

import pytest

from src.contracts import Asset, Profile, RunStatus
from src.operator_cli import main
from src.siemens_advisories import Applicability, evaluate, load_catalog
from src.siemens_identity import Identity, IdentityField, load_identity
from src.target_assessment import assess_target
from src.target_models import Mode, Origin, TargetRequest

ROOT = Path(__file__).resolve().parents[1]
SIEMENS = ROOT / "data/siemens_fixtures"
ASSET = Asset("sample-s7-1200", ip_address("192.0.2.10"))
CATALOG = SIEMENS / "advisories.json"


def request(**changes):
    return replace(TargetRequest(
        str(ASSET.address), ASSET.asset_id, ROOT / "config/policy_target_fixture.yaml",
        (102,), Profile.OT_ASSESSMENT, Mode.FULL,
        ROOT / "data/target_fixtures/s7-1200.json",
        siemens_evidence=(SIEMENS / "s7-1200-diagnostic.json",),
        siemens_advisories=CATALOG,
    ), **changes)


@pytest.mark.parametrize(("file", "target", "name", "family", "source"), [
    ("s7-1200-diagnostic.json", "192.0.2.10", "sample-s7-1200", "siemens_s7_1200", "normalized_diagnostic_export"),
    ("s7-1500-capture.json", "192.0.2.15", "sample-s7-1500", "siemens_s7_1500", "sanitized_capture_metadata"),
    ("plcsim-export.json", "192.0.2.20", "sample-plcsim", "siemens_plcsim", "normalized_simulator_export"),
    ("unknown-partial.json", "192.0.2.30", "sample-other", "unknown_siemens", "synthetic_fixture"),
])
def test_normalized_sources_preserve_simulation(file, target, name, family, source):
    identity = Identity(load_identity(SIEMENS / file, Asset(name, ip_address(target)), 1))
    row, = identity.resolve(IdentityField.FAMILY)
    assert row.value == family and row.source == source and row.confidence == "simulated"
    assert row.evidence_ref == "siemens/1"
    if file == "s7-1500-capture.json":
        assert row.observed_at == "2026-01-15T10:00:00+00:00"
    if file in {"unknown-partial.json", "plcsim-export.json"}:
        assert identity.value(IdentityField.FIRMWARE) is None


def test_range_boundaries_revision_and_no_confirmed_applicability():
    identity = Identity(load_identity(SIEMENS / "s7-1200-diagnostic.json", ASSET, 1))
    matches, mismatches = load_catalog(CATALOG)
    result = evaluate(identity, matches)
    assert result.disposition is Applicability.CANDIDATE
    assert not result.confirmed_applicability
    assert evaluate(identity, mismatches).disposition is Applicability.EXCLUDED
    revised = replace(matches, revisions=("A2",))
    assert evaluate(identity, revised).reasons == ("outside_hardware_revision_scope",)
    firmware = next(row for row in identity.observations if row.field is IdentityField.FIRMWARE)
    changed = Identity(tuple(replace(row, value="4.5") if row is firmware else row for row in identity.observations))
    assert evaluate(changed, matches).disposition is Applicability.EXCLUDED
    assert evaluate(changed, mismatches).disposition is Applicability.CANDIDATE


def test_conflicting_firmware_is_retained_and_blocks_candidate(tmp_path):
    result = assess_target(request(
        siemens_evidence=(SIEMENS / "s7-1200-diagnostic.json", SIEMENS / "conflicting-firmware.json"),
    ), output_dir=tmp_path)
    assert result.run.status is RunStatus.SUCCEEDED
    assert result.siemens["identity_status"] == "conflicting"
    row = result.siemens["fields"]["firmware_version"]
    assert row["value"] is None
    assert {observation["value"] for observation in row["observations"]} == {"4.4", "4.5"}
    assert result.siemens["advisories"][0]["disposition"] == "indeterminate"
    assert "conflicting_firmware_version" in result.siemens["advisories"][0]["reasons"]
    assert not result.advisories
    assert "siemens_verify_firmware" in {item.code for item in result.recommendations}


@pytest.mark.parametrize("patch", [
    {"origin": "live"},
    {"observed_at": "2026-01-15T10:00:00"},
    {"fields": {"mlfb": "../invalid"}},
    {"fields": {"cpu_model": False}},
    {"fields": {"password": None}},
    {"schema_version": 2},
    {"target": "192.0.2.99"},
])
def test_invalid_evidence_is_rejected_without_io(tmp_path, monkeypatch, patch):
    raw = json.loads((SIEMENS / "s7-1200-diagnostic.json").read_text())
    path = tmp_path / "invalid.json"
    path.write_text(json.dumps(raw | patch))
    monkeypatch.setattr(socket, "socket", lambda *args: pytest.fail("unexpected network operation"))
    result = assess_target(request(siemens_evidence=(path,)), output_dir=tmp_path)
    assert result.run.status is RunStatus.FAILED
    assert result.run.reason == "invalid_evidence_input"
    assert result.run.report_path is None


def test_imported_advisory_requires_official_reference_and_eligible_provenance(tmp_path):
    raw = json.loads(CATALOG.read_text())[0]
    raw.update(id="SSA-999999", synthetic=False, source_reference="https://cert-portal.siemens.com/productcert/")
    path = tmp_path / "record.json"
    path.write_text(json.dumps([raw]))
    record, = load_catalog(path)
    simulated = Identity(load_identity(SIEMENS / "s7-1200-diagnostic.json", ASSET, 1))
    assert evaluate(simulated, record).disposition is Applicability.INDETERMINATE
    imported = Identity(tuple(replace(item, origin=Origin.IMPORTED) for item in simulated.observations))
    assert evaluate(imported, record).disposition is Applicability.CANDIDATE
    raw["source_reference"] = "https://cert-portal.siemens.com.example.invalid/"
    path.write_text(json.dumps([raw]))
    with pytest.raises(ValueError):
        load_catalog(path)


def test_port_hint_never_creates_identity(tmp_path):
    path = tmp_path / "ports.json"
    path.write_text(json.dumps({"target": str(ASSET.address), "asset_id": ASSET.asset_id,
                               "origin": "simulated", "services": [{"port": 102, "state": "open"}]}))
    result = assess_target(request(fixture=path, siemens_evidence=()), output_dir=tmp_path)
    assert result.observations[0].protocol_hint
    assert result.siemens["identity_status"] == "unknown"
    assert result.siemens["fields"]["product_family"]["value"] is None
    assert all(item["disposition"] == "indeterminate" for item in result.siemens["advisories"])


def test_cli_device_view_and_json_report(tmp_path, capsys):
    assert main([
        "assess", str(ASSET.address), "--asset-id", ASSET.asset_id, "--policy", str(request().policy_path),
        "--fixture", str(request().fixture), "--port", "102", "--mode", "full",
        "--siemens-evidence", str(SIEMENS / "s7-1200-diagnostic.json"), "--siemens-advisories", str(CATALOG),
        "--output-dir", str(tmp_path),
    ]) == 0
    output = capsys.readouterr().out
    assert "Siemens device intelligence · unverified" in output
    assert "LAB1200-A" in output and "LAB-S7-0001: candidate" in output
    report = json.loads(next(tmp_path.glob("target_assessment_*.json")).read_text())
    assert report["confirmed_findings"] == []
    assert report["siemens"]["advisories"][0]["source_verification"] == "synthetic"


def test_unknown_variant_and_partial_evidence_stay_unverified(tmp_path):
    result = assess_target(request(
        target="192.0.2.30", asset_id="sample-other", ports=(502,),
        fixture=ROOT / "data/target_fixtures/other-industrial.json",
        siemens_evidence=(SIEMENS / "unknown-partial.json",),
    ), output_dir=tmp_path)
    assert result.siemens["fields"]["firmware_version"]["status"] == "unknown"
    assert result.siemens["fields"]["protocol_variant"]["value"] == "future-variant"
    recommendation = next(item for item in result.recommendations if item.code == "siemens_unsupported_protocol")
    assert recommendation.availability == "unavailable"
    assert recommendation.evidence_requirements == ("vendor or simulator documentation",)


@pytest.mark.parametrize("data", ["{", "null", '{"schema_version": true}', '["unexpected"]'])
def test_malformed_evidence_json(tmp_path, data):
    path = tmp_path / "malformed.json"
    path.write_text(data)
    with pytest.raises(ValueError):
        load_identity(path, ASSET, 1)
