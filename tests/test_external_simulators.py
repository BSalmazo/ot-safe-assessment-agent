"""Interoperability tests for optional third-party loopback implementations."""
import asyncio
import json
import os
from pathlib import Path

import pytest

from src.adaptive_state import Question
from src.copilot import Copilot
from src.industrial_lab import list_adapters, run_lab, save_record
from src.operator_cli import main
from src.operator_config import load_config
from src.report_view import evidence_sections, report_sections
from src.sessions import SessionStore, session_state

ADAPTERS = (("snap7", 4), ("pymodbus", 5), ("asyncua", 11), ("asyncua_secure", 11))


def require(adapter):
    if not list_adapters()[adapter]["available"]:
        if os.environ.get("OTSAFE_REQUIRE_EXTERNAL") == "1":
            pytest.fail(f"Required external lab package for {adapter} is unavailable")
        pytest.skip(f"Optional external lab package for {adapter} is unavailable")


@pytest.mark.parametrize("adapter,count", ADAPTERS)
def test_external_server_fields_match_ground_truth(adapter, count):
    require(adapter)
    result = run_lab(adapter)
    assert result["listener"] == "127.0.0.1" and result["result"] == "passed"
    benchmark = result["benchmark"]
    assert benchmark["correct"] == benchmark["expected"] == count
    assert benchmark["missing"] == benchmark["incorrect"] == 0
    assert benchmark["duration_ms"] > 0
    observed = result["evidence"]["records"][0]["fields"]
    if adapter == "pymodbus":
        assert "firmware" not in observed and observed["device_revision"] == "3.2"
    elif adapter == "snap7":
        assert observed["firmware"] == "3.3.0" and "manufacturer" not in observed
        assert "product_family" not in observed and "serial_number" not in observed
    else:
        assert observed["firmware"] == "2.7.1"
        assert observed["software_version"] == "4.3.2"
    if adapter == "asyncua_secure":
        assert len(observed["certificate_sha256"]) == 64
        assert "tls_version" not in observed


def test_external_secure_evidence_correlates_synthetic_advisory_in_saved_report(tmp_path, monkeypatch):
    require("asyncua_secure")
    evidence = tmp_path / "device.json"
    save_record(evidence, run_lab("asyncua_secure"))
    catalog = tmp_path / "catalog.json"
    catalog.write_text(json.dumps([{
        "id": "LAB-SYNTHETIC-UA", "manufacturer": "Northstar Automation", "product_family": "Vector UA",
        "from": "2.7.0", "before": "2.8.0", "source": "https://nvd.nist.gov/",
        "published_at": "2026-01-01T00:00:00Z", "severity": "medium", "remediation": "Review lab settings.",
    }]))
    config = tmp_path / "config.json"
    import socket

    def unexpected(*args, **kwargs):
        pytest.fail("The recorded assessment attempted network I/O")

    monkeypatch.setattr(socket, "socket", unexpected)
    assert main(["--config", str(config), "assess", "127.0.0.1", "--offline",
                 "--industrial-evidence", str(evidence), "--industrial-catalog", str(catalog)]) == 0
    cfg = load_config(config, allow_missing=True)
    store = SessionStore(cfg.sessions_path)
    state = session_state(store.get(store.list()[0]["id"]))
    report = json.loads(next(cfg.reports_dir.glob("*.json")).read_text())
    assert report["confirmed_findings"] == []
    assert report["industrial"]["fields"]["firmware"]["observations"][0]["validation"] == "loopback_diagnostic"
    assert any(section.title == "Generic device and encryption evidence" for section in report_sections(report))
    assert report["industrial"]["advisory_candidates"][0]["applicability"] == "potentially_applicable"
    answer = Copilot().ask(state, Question.PROTOCOL)
    assert "SignAndEncrypt" in answer.explanation
    for reference in answer.evidence_ids:
        assert any(section.title.startswith(f"Evidence {reference} · ") for section in evidence_sections(report))


def test_external_lab_requires_review_and_persists_named_assessment(tmp_path):
    require("pymodbus")
    pytest.importorskip("textual")
    from src.tui import NAVIGATION, OperatorApp

    async def scenario():
        app = OperatorApp(tmp_path / "config.json")
        async with app.run_test(size=(100, 30)) as pilot:
            index = [page for _, page in NAVIGATION].index("tools")
            await pilot.press("home", *("down" for _ in range(index)), "enter")
            await pilot.click("#go-lab")
            app.query_one("#lab-adapter").value = "pymodbus"
            await pilot.click("#lab-run")
            assert app.focused.id == "decline-offline"
            await pilot.press("escape")
            assert not app.lab_busy and app.lab_record is None
            await pilot.click("#lab-run")
            await pilot.press("shift+tab", "enter")
            for _ in range(120):
                if app.lab_record:
                    break
                await pilot.pause(.05)
            assert app.lab_record["benchmark"]["correct"] == 5
            capture = os.environ.get("OTS_CAPTURE_DIR")
            if capture:
                app.save_screenshot(filename="rc7-pymodbus-benchmark.svg", path=capture)
            await pilot.click("#lab-assess")
            await pilot.press("shift+tab", "enter")
            for _ in range(120):
                if app.last_result:
                    break
                await pilot.pause(.05)
            assert app.last_result.industrial["fields"]["manufacturer"]["value"] == "Rivermill Instruments"
            await pilot.press("ctrl+r")
            await pilot.click("#current-report")
            assert app.report_data["industrial"]["fields"]["product_code"]["value"] == "LAB-MB-701"
            if capture:
                app.save_screenshot(filename="rc7-pymodbus-assessment.svg", path=capture)

    asyncio.run(scenario())
