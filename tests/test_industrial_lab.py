import asyncio
import json
import os
from pathlib import Path
import shutil
import socket

import pytest

from src.adaptive_state import Question, explain
from src.industrial import Protocol, advisory_candidates, capability_matrix, import_evidence, summarize
from src.industrial_lab import compare_recordings, list_adapters, run_lab, save_record
from src.operator_cli import main
from src.report_view import evidence_sections, report_sections
from src.target_assessment import assess_target
from src.target_models import TargetRequest
from src.contracts import Profile


FIXTURES = Path(__file__).resolve().parents[1] / "data/industrial_fixtures"


def test_registry_covers_transports_without_active_support_claims():
    rows = {item["protocol"]: item for item in capability_matrix()}
    assert set(rows) == set(Protocol)
    assert rows[Protocol.PROFINET]["transport"] == "Ethernet"
    assert "Layer 2" in rows[Protocol.ETHERCAT]["constraint"]
    assert rows[Protocol.MODBUS]["validation"] == "loopback_simulator"
    assert rows[Protocol.UNKNOWN]["live_target"] == "No application operations"
    assert "never" in rows[Protocol.S7]["confidence"]


def test_vendor_fields_unknown_and_conflicting_encryption():
    gateway = import_evidence(FIXTURES / "gateway.json", "127.0.0.1")
    opc = import_evidence(FIXTURES / "opc-device.json", "127.0.0.1")
    assert summarize(gateway)["hardware_model"]["value"] == "EC_LAB"
    assert summarize(opc)["encryption"]["status"] == "unknown"
    assert summarize(opc)["security_configuration"]["value"].endswith("endpoint mode")
    merged = summarize(gateway + opc)
    assert merged["manufacturer"]["status"] == "conflicting"
    assert merged["protocol_family"]["value"] is None
    with pytest.raises(ValueError, match="target-bound"):
        import_evidence(FIXTURES / "gateway.json", "127.0.0.2")


def test_unknown_protocol_and_conflicting_protection():
    from src.industrial import Evidence, Source, fields

    left = fields({"protocol_family": "unknown", "encryption": "unencrypted"})
    right = fields({"encryption": "encrypted"})
    identity = summarize((
        Evidence(left, Source.IMPORTED, "First local recording", "2026-01-01T00:00:00Z"),
        Evidence(right, Source.IMPORTED, "Second local recording", "2026-01-02T00:00:00Z"),
    ))
    assert identity["protocol_family"]["status"] == "unknown"
    assert identity["encryption"]["status"] == "conflicting"
    with pytest.raises(ValueError, match="Conflicting"):
        fields({"encryption": "unencrypted", "tls_version": "TLSv1.3"})


def test_vendor_advisory_correlation_is_candidate_only(tmp_path):
    catalog = tmp_path / "synthetic-catalog.json"
    catalog.write_text(json.dumps([{
        "id": "LAB-EXAMPLE-001", "manufacturer": "Example Controls", "product_family": "Edge Lab",
        "from": "1.0", "before": "1.1", "source": "https://nvd.nist.gov/",
        "published_at": "2026-01-01T00:00:00Z", "severity": "medium", "remediation": "Review lab settings.",
    }]))
    identity = summarize(import_evidence(FIXTURES / "gateway.json", "127.0.0.1"))
    candidates = advisory_candidates(catalog, identity)
    assert candidates[0].applicability == "potentially_applicable"
    assert candidates[0].published_at == "2026-01-01T00:00:00Z"
    assert not advisory_candidates(catalog, summarize(import_evidence(FIXTURES / "opc-device.json", "127.0.0.1")))


@pytest.mark.parametrize("adapter,want", [("http", "unencrypted"), ("https", "encrypted"), ("mqtt", "unencrypted"), ("modbus_tcp", "unencrypted")])
def test_local_protocol_interop(adapter, want, tmp_path):
    if not list_adapters()[adapter]["available"]:
        if os.environ.get("OTSAFE_REQUIRE_LAB") == "1":
            pytest.fail(f"Required optional simulator for {adapter} is unavailable")
        pytest.skip(f"Optional simulator for {adapter} is unavailable")
    result = run_lab(adapter)
    assert result["listener"] == "127.0.0.1" and result["result"] == "passed"
    path = tmp_path / "lab.json"
    save_record(path, result)
    with pytest.raises(FileExistsError):
        save_record(path, result)
    observed = summarize(import_evidence(path, "127.0.0.1"))
    assert observed["protocol_family"]["value"] == adapter
    assert observed["encryption"]["value"] == want
    assert observed["encryption"]["observations"][0]["confidence"] == "simulated"
    if adapter == "modbus_tcp":
        assert observed["device_revision"]["value"] == "1.0"
        assert observed["firmware"]["status"] == "unknown"
    if adapter == "https":
        assert observed["tls_version"]["value"].startswith("TLSv")
        assert len(observed["certificate_sha256"]["value"]) == 64


def test_simulator_cleanup_after_error():
    from src.industrial_lab import _http
    with pytest.raises(RuntimeError), _http() as port:
        raise RuntimeError("abort the synthetic check")
    with pytest.raises(ConnectionRefusedError):
        socket.create_connection(("127.0.0.1", port), timeout=.5)


def test_private_remote_record_comparison_never_connects(tmp_path, monkeypatch):
    manifest = FIXTURES / "private-https-ground-truth.json"
    evidence = tmp_path / "record.json"
    if not shutil.which("openssl"):
        pytest.skip("OpenSSL creates the optional loopback certificate")
    save_record(evidence, run_lab("https", record_for="10.40.0.12"))
    monkeypatch.setattr(socket, "create_connection", lambda *args: pytest.fail("unexpected network operation"))
    assert compare_recordings(manifest, evidence)["result"] == "passed"
    data = json.loads(evidence.read_text())
    data["records"][0]["fields"]["manufacturer"] = "Example Controls"
    evidence.write_text(json.dumps(data))
    assert compare_recordings(manifest, evidence)["result"] == "mismatch"
    with pytest.raises(ValueError, match="RFC 1918"):
        run_lab("https", record_for="8.8.8.8")
    forged = tmp_path / "public.json"
    forged.write_text(manifest.read_text().replace("10.40.0.12", "8.8.8.8"))
    with pytest.raises(ValueError, match="RFC 1918"):
        compare_recordings(forged, evidence)


def test_evidence_only_assessment_keeps_network_unobserved(tmp_path, monkeypatch):
    monkeypatch.setattr(socket, "create_connection", lambda *args: pytest.fail("unexpected network operation"))
    path = FIXTURES / "gateway.json"
    config_path = tmp_path / "config.json"
    from src.operator_config import RegisteredTarget
    from src.target_models import Mode
    command = ["--config", str(config_path), "assess", "127.0.0.1", "--offline",
               "--industrial-evidence", str(path)]
    assert main([*command, "--review"]) == 0
    assert main(command) == 0
    inline_policy = RegisteredTarget("127.0.0.1", (80,)).request("lab", tmp_path, Mode.QUICK).inline_policy
    result = assess_target(TargetRequest("127.0.0.1", "lab", None, (80,), Profile.OT_ASSESSMENT,
                           inline_policy=inline_policy, industrial_evidence=(path,)), output_dir=tmp_path)
    assert result.industrial["fields"]["manufacturer"]["value"] == "Example Controls"
    assert result.observations[0].state == "not_observed"
    report = json.loads(result.run.report_path.read_text())
    assert not report["confirmed_findings"]
    assert "unencrypted" in explain(result.assessment_state, Question.PROTOCOL)
    assert any("Generic device" in section.title for section in report_sections(report))
    assert evidence_sections(report)


def test_keyboard_lab_navigation_and_loopback_worker(tmp_path):
    pytest.importorskip("textual")
    from rich.console import Console
    from src.tui import NAVIGATION, OperatorApp

    async def scenario():
        app = OperatorApp(tmp_path / "config.json")
        async with app.run_test(size=(80, 24)) as pilot:
            index = [page for _, page in NAVIGATION].index("tools")
            await pilot.press("home", *("down" for _ in range(index)), "enter")
            await pilot.click("#go-lab")
            assert app.query_one("#pages").current == "lab"
            await pilot.click("#lab-run")
            for _ in range(50):
                if not app.lab_busy:
                    break
                await pilot.pause(.02)
            assert not app.lab_busy
            console = Console(record=True, width=80)
            console.print(app.query_one("#lab-data").renderable)
            assert "Validation passed" in console.export_text()
            capture = os.environ.get("OTS_CAPTURE_DIR")
            if capture:
                app.save_screenshot(filename="industrial-test-lab.svg", path=capture)
            await pilot.click("#lab-assess")
            assert app.focused.id == "decline-offline"
            await pilot.press("escape")
            assert not app.running
            await pilot.click("#lab-assess")
            await pilot.press("shift+tab")
            assert app.focused.id == "approve-offline"
            await pilot.press("enter")
            for _ in range(100):
                if app.last_result is not None:
                    break
                await pilot.pause(.02)
            assert app.last_result is not None, str(app.query_one("#progress-state").renderable)
            assert app.last_result.industrial["fields"]["manufacturer"]["value"] == "Example Controls"
            assert app.last_result.run.report_path.is_file()
            from src.sessions import SessionStore
            from src.operator_config import load_config
            cfg = load_config(app.config_path, allow_missing=True)
            assert SessionStore(cfg.sessions_path).list()[0]["alias"] == "lab-http"
            assert app.query_one("#pages").current == "progress"
            await pilot.press("ctrl+r")
            await pilot.click("#current-report")
            assert app.report_data["industrial"]["fields"]["encryption"]["value"] == "unencrypted"
            if capture:
                app.save_screenshot(filename="lab-assessment-report.svg", path=capture)

    asyncio.run(scenario())
