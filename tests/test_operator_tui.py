import asyncio
from dataclasses import replace
from pathlib import Path
from threading import Event

import pytest

pytest.importorskip("textual")
from textual.widgets import Select, Static, TabbedContent

from src.contracts import RunStatus
from src.operator_config import RegisteredTarget, load_config
from src.tui import OperatorApp

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "data/target_fixtures/s7-1200.json"


def configured(tmp_path):
    path = tmp_path / "config.json"
    config = load_config(path, allow_missing=True)
    replace(config, targets={"sample-s7-1200": RegisteredTarget(
        "192.0.2.10", (102, 4840), str(FIXTURE),
    )}).store()
    return path


async def wait_for(pilot, predicate):
    for _ in range(100):
        if predicate():
            return
        await pilot.pause(0.02)
    pytest.fail("TUI did not reach expected state")


def test_navigation_assessment_and_report(tmp_path):
    async def scenario():
        app = OperatorApp(configured(tmp_path))
        async with app.run_test(size=(120, 35)) as pilot:
            tabs = app.query_one(TabbedContent)
            assert tabs.active == "dashboard"
            await pilot.press("ctrl+g")
            assert tabs.active == "config"
            await pilot.press("ctrl+d")
            assert tabs.active == "doctor"
            assert "PyYAML" in str(app.query_one("#doctor-data", Static).render())
            await pilot.press("ctrl+n")
            assert tabs.active == "new"
            app.query_one("#target", Select).value = "sample-s7-1200"
            app.query_one("#mode", Select).value = "full"
            await pilot.click("#start")
            await wait_for(pilot, lambda: app.last_result is not None)
            assert app.last_result.run.status is RunStatus.SUCCEEDED
            assert "simulated" in str(app.query_one("#progress-state", Static).render())
            assert "protocol hypothesis" in str(app.query_one("#services-data", Static).render())
            assert "LAB-0001" in str(app.query_one("#findings-data", Static).render())
            assert "review_configuration" in str(app.query_one("#recommendations-data", Static).render())
            await pilot.press("ctrl+r")
            assert tabs.active == "reports"
            app.query_one("#report-select", Select).value = str(app.last_result.run.report_path)
            await pilot.pause()
            assert "single_target" in str(app.query_one("#report-data", Static).render())

    asyncio.run(scenario())


def test_ui_remains_responsive_while_worker_runs_and_can_cancel(tmp_path, monkeypatch):
    from src.target_assessment import assess_target

    started = Event()
    release = Event()

    def delayed(request, **kwargs):
        started.set()
        if not release.wait(5):
            raise TimeoutError
        return assess_target(request, **kwargs)

    monkeypatch.setattr("src.tui.assess_target", delayed)

    async def scenario():
        app = OperatorApp(configured(tmp_path))
        async with app.run_test(size=(120, 35)) as pilot:
            await pilot.press("ctrl+n")
            app.query_one("#target", Select).value = "sample-s7-1200"
            await pilot.click("#start")
            await wait_for(pilot, started.is_set)
            await pilot.press("ctrl+r")
            assert app.query_one(TabbedContent).active == "reports"
            assert app.running
            await pilot.press("ctrl+x")
            assert app.cancelled.is_set()
            release.set()
            await wait_for(pilot, lambda: app.last_result is not None)
            assert app.last_result.run.status is RunStatus.CANCELLED

    asyncio.run(scenario())


def test_configuration_form_registers_target_and_handles_missing_fixture(tmp_path):
    from textual.widgets import Input

    async def scenario():
        config = tmp_path / "config.json"
        app = OperatorApp(config)
        with_fixture = tmp_path / "fixture.json"
        with_fixture.write_bytes(FIXTURE.read_bytes())
        async with app.run_test(size=(120, 35)) as pilot:
            await pilot.press("ctrl+g")
            for key, value in {
                "name": "sample-s7-1200", "ip": "192.0.2.10", "ports": "102",
                "fixture": str(with_fixture),
            }.items():
                app.query_one(f"#asset-{key}", Input).value = value
            app.save_target()
            assert load_config(config).targets["sample-s7-1200"].ports == (102,)
            with_fixture.unlink()
            await pilot.press("ctrl+n")
            await pilot.click("#start")
            await wait_for(pilot, lambda: app.last_result is not None)
            assert app.last_result.run.status is RunStatus.FAILED
            assert "invalid_evidence_input" in str(app.query_one("#progress-state", Static).render())

    asyncio.run(scenario())


def test_siemens_view_renders_provenance_and_candidates(tmp_path):
    from textual.widgets import Input

    async def scenario():
        app = OperatorApp(configured(tmp_path))
        data = ROOT / "data/siemens_fixtures"
        async with app.run_test(size=(120, 35)) as pilot:
            await pilot.press("ctrl+n")
            app.query_one("#target", Select).value = "sample-s7-1200"
            app.query_one("#mode", Select).value = "full"
            app.query_one("#siemens-evidence", Input).value = str(data / "s7-1200-diagnostic.json")
            app.query_one("#siemens-advisories", Input).value = str(data / "advisories.json")
            await pilot.click("#start")
            await wait_for(pilot, lambda: app.last_result is not None)
            app.action_screen_tab("siemens")
            await pilot.pause()
            assert app.query_one(TabbedContent).active == "siemens"
            rendered = str(app.query_one("#siemens-data", Static).render())
            assert "LAB1200-A" in rendered
            assert "simulated · normalized_diagnostic_export" in rendered
            assert "LAB-S7-0001: candidate" in rendered
            assert "Unavailable: live PLC/simulator identity" in rendered

    asyncio.run(scenario())


def test_siemens_view_renders_offline_capture_and_diagnostics(tmp_path):
    from textual.widgets import Checkbox, Input

    async def scenario():
        app = OperatorApp(configured(tmp_path))
        data = ROOT / "data/identification_fixtures"
        async with app.run_test(size=(125, 44)) as pilot:
            await pilot.press("ctrl+n")
            app.query_one("#target", Select).value = "sample-s7-1200"
            app.query_one("#pcap", Input).value = str(data / "synthetic.pcap")
            app.query_one("#pcap-synthetic", Checkbox).value = True
            app.query_one("#diagnostic-export", Input).value = str(data / "diagnostic-manifest.json")
            await pilot.click("#start")
            await wait_for(pilot, lambda: app.last_result is not None)
            app.action_screen_tab("siemens")
            await pilot.pause()
            rendered = str(app.query_one("#siemens-data", Static).render())
            assert "Offline PCAP (simulated): 3/4 target packets" in rendered
            assert "tpkt_cotp_connection_confirm (observed)" in rendered
            assert "OPC UA DI observations · simulated" in rendered
            assert "Independently validated service identity: unavailable" in rendered

    asyncio.run(scenario())
