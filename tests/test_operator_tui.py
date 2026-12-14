import asyncio
from dataclasses import replace
from io import StringIO
from pathlib import Path
from threading import Event

import pytest

pytest.importorskip("textual")
from rich.console import Console
from textual.widgets import Select, Static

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


def rendered(app, selector, width=100):
    output = StringIO()
    Console(file=output, width=width).print(app.query_one(selector, Static).renderable)
    return output.getvalue()


async def navigate(app, pilot, destination):
    from src.tui import NAVIGATION, PAGE_GROUP, SUBSECTIONS

    nav = app.query_one("#navigation")
    group = PAGE_GROUP[destination]
    index = [page for _, page in NAVIGATION].index(group)
    await pilot.press("f2", "home")
    if index:
        await pilot.press(*(["down"] * index))
    assert nav.get_option_at_index(nav.highlighted).id == group
    await pilot.press("enter")
    if len(SUBSECTIONS[group]) > 1:
        await pilot.click(f"#go-{destination}")
    else:
        await pilot.press("right")
    assert app.query_one("#pages").current == destination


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
            tabs = app.query_one("#pages")
            assert tabs.current == "new"
            await pilot.press("ctrl+g")
            assert tabs.current == "config"
            await pilot.press("f6")
            assert tabs.current == "doctor"
            assert "PyYAML" in str(app.query_one("#doctor-data", Static).render())
            await pilot.press("ctrl+n")
            assert tabs.current == "new"
            app.query_one("#target", Select).value = "sample-s7-1200"
            app.query_one("#mode", Select).value = "full"
            await pilot.pause()
            await pilot.click("#start-saved")
            await wait_for(pilot, lambda: app.last_result is not None)
            assert app.last_result.run.status is RunStatus.SUCCEEDED
            assert "Simulated" in rendered(app, "#metric-coverage")
            assert "port hypothesis" in app.query_one("#services-table").description("102/tcp")
            assert "LAB-0001" in rendered(app, "#findings-data")
            assert any(card.title == "Verify protocols" for card in app.query("RecommendationCard"))
            await pilot.press("ctrl+r")
            assert tabs.current == "reports"
            app.query_one("#report-select", Select).value = str(app.last_result.run.report_path)
            await pilot.pause()
            assert "Executive summary" in rendered(app, "#report-data")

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
            await pilot.pause()
            await pilot.click("#start-saved")
            await wait_for(pilot, started.is_set)
            await pilot.press("ctrl+r")
            assert app.query_one("#pages").current == "reports"
            assert app.running
            await pilot.press("ctrl+x")
            assert app.cancelled.is_set()
            await pilot.press("f1")
            release.set()
            await wait_for(pilot, lambda: app.last_result is not None)
            await pilot.press("escape")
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
            await pilot.pause()
            await pilot.click("#start-saved")
            await wait_for(pilot, lambda: app.last_result is not None)
            assert app.last_result.run.status is RunStatus.FAILED
            assert "Invalid evidence input" in rendered(app, "#result-note")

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
            await pilot.pause()
            await pilot.click("#start-saved")
            await wait_for(pilot, lambda: app.last_result is not None)
            app.action_screen_tab("siemens")
            await pilot.pause()
            assert app.query_one("#pages").current == "siemens"
            assert "Lab 1200" in rendered(app, "#siemens-data")
            await pilot.press("ctrl+r")
            await pilot.click("#current-report")
            details = rendered(app, "#report-data")
            assert "normalized diagnostic export" in details and "LAB-S7-0001" in details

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
            await pilot.pause()
            await pilot.click("#start-saved")
            await wait_for(pilot, lambda: app.last_result is not None)
            app.action_screen_tab("siemens")
            await pilot.pause()
            await pilot.press("ctrl+r")
            await pilot.click("#current-report")
            assert app.report_data["identification"]["capture"]["scoped_packets"] == 3
            assert app.report_data["identification"]["diagnostic_export"]["status"] == "simulated"
            from src.report_view import evidence_sections
            assert any(section.title == "Offline packet capture" for section in evidence_sections(app.report_data))

    asyncio.run(scenario())


def test_terminal_entry_point_selects_unified_workbench(tmp_path, monkeypatch):
    from src.operator_cli import main

    opened = []
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    monkeypatch.setattr("sys.stdout.isatty", lambda: True)
    monkeypatch.setattr(OperatorApp, "run", lambda app: opened.append(app))
    assert main(["--config", str(tmp_path / "config.json")]) == 0
    assert len(opened) == 1


@pytest.mark.parametrize("target,public", [("10.2.3.4", False), ("8.8.8.8", True)])
def test_first_run_review_decline_authorize_and_resume(tmp_path, monkeypatch, target, public):
    import os
    from textual.widgets import Button, Input
    from src.sessions import SessionStore
    from src.target_assessment import assess_target
    from src.target_models import PortState

    captured = []
    path = tmp_path / "config.json"

    def simulate(request, **kwargs):
        def connector(address, port, timeout):
            captured.append((str(address), port, timeout))
            return PortState.OPEN
        return assess_target(request, connector=connector, **kwargs)

    monkeypatch.setattr("src.tui.assess_target", simulate)

    async def scenario():
        app = OperatorApp(path)
        async with app.run_test(size=(112, 33)) as pilot:
            capture = os.environ.get("OTS_CAPTURE_DIR") if not public else None

            def screenshot(name):
                if capture:
                    app.save_screenshot(filename=name + ".svg", path=capture)

            screenshot("terminal-main-menu")
            await pilot.press("ctrl+n")
            app.query_one("#target-ip", Input).value = target
            app.query_one("#target-port", Input).value = "102"
            await pilot.pause()
            assert app.query_one("#start", Button).disabled
            await pilot.click("#review-scope")
            assert "no application payload" in str(app.query_one("#scope-requirements", Static).render())
            assert ("Authorize public IP" if public else "Authorize and start") in str(app.query_one("#start", Button).label)
            screenshot("terminal-scope-review")
            await pilot.click("#decline-scope")
            assert not captured
            assert not load_config(path, allow_missing=True).sessions_path.exists()
            await pilot.click("#review-scope")
            await pilot.click("#start")
            await wait_for(pilot, lambda: app.last_result is not None)
            assert app.last_result.run.status is RunStatus.SUCCEEDED
            assert captured[0][:2] == (target, 102)
            assert not path.exists()
            store = SessionStore(load_config(path, allow_missing=True).sessions_path)
            assert len(store.assets()) == 1 and store.assets()[0]["alias"].startswith("target-")
            session = store.list()[0]
            assert session["id"] == app.session_id
            screenshot("terminal-assessment-status")
            await navigate(app, pilot, "copilot")
            await pilot.pause()
            await pilot.click("#ask")
            assert store.conversation(session["id"])
            assert "What do we know about this device?" in rendered(app, "#chat-answer")
            screenshot("terminal-copilot")
            await navigate(app, pilot, "recommendations")
            assert await pilot.click("#manual-decision CollapsibleTitle")
            await pilot.pause()
            code = app.last_result.recommendations[0].code
            app.query_one("#decision-code", Select).value = code
            assert await pilot.click("#reject-check")
            assert store.decisions(session["id"])[code] == 0
            await pilot.press("ctrl+r")
            await pilot.click("#current-report")
            assert "Executive summary" in rendered(app, "#report-data")
            screenshot("terminal-report")
            await pilot.press("escape")
            await navigate(app, pilot, "resume")
            app.query_one("#resume-select", Select).value = session["id"]
            await pilot.click("#resume-session")
            assert app.session_id == session["id"]
            assert len(captured) == 1

    asyncio.run(scenario())


def test_update_menu_displays_notes_and_requires_operator_approval(tmp_path, monkeypatch):
    from textual.widgets import Button
    from src.updates import Release

    requests = []
    release = Release("v2.0.0-rc.3", "Official release notes")
    monkeypatch.setattr("src.tui.check_release", lambda installed, channel: release)

    def prepare(selected, *, progress, phase):
        requests.append(selected)
        progress(5, 10)
        phase("Installing tested release…")

    monkeypatch.setattr("src.tui.install_release", prepare)

    async def scenario():
        app = OperatorApp(tmp_path / "config.json")
        async with app.run_test(size=(80, 24)) as pilot:
            await navigate(app, pilot, "updates")
            approve = app.query_one("#prepare-update", Button)
            assert approve.disabled
            await pilot.click("#check-updates")
            await wait_for(pilot, lambda: not approve.disabled)
            data = app.query_one("#update-data", Static)
            assert "Official release notes" in str(data.render())
            assert not requests
            import os
            capture = os.environ.get("OTS_CAPTURE_DIR")
            if capture:
                app.save_screenshot(filename="updates-review.svg", path=capture)
            await pilot.click("#prepare-update")
            await wait_for(pilot, lambda: "Installed v2.0.0-rc.3" in str(data.render()))
            assert requests == [release]
            if capture:
                app.save_screenshot(filename="updates-installed.svg", path=capture)

    asyncio.run(scenario())
