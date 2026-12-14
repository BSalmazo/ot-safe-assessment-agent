"""Keyboard and layout regressions for the primary terminal workbench."""
import asyncio
import json
import os
from pathlib import Path
from xml.etree import ElementTree

import pytest

pytest.importorskip("textual")
from textual.widgets import Button, Collapsible, Input, Select, Static, TabbedContent

from src.operator_cli import main
from src.operator_config import load_config
from src.report_exports import export_report
from src.report_view import evidence_sections, report_sections
from src.sessions import SessionStore
from src.tui import OperatorApp
from src.tui_components import HelpScreen, Navigation, ReportScroll

FIXTURE = Path(__file__).resolve().parents[1] / "data/target_fixtures/s7-1200.json"


def capture(app, path, name, size):
    configured = os.environ.get("OTS_CAPTURE_DIR")
    directory = Path(configured) if configured else path
    prefix = f"{size[0]}x{size[1]}"
    image = directory / f"{prefix}-{name}.svg"
    app.save_screenshot(filename=image.name, path=str(directory))
    svg = ElementTree.parse(image)
    return " ".join(
        text
        for item in svg.findall(".//{http://www.w3.org/2000/svg}text")
        if (text := "".join(item.itertext()).replace("\xa0", " ").strip())
    )


def seed(tmp_path):
    path = tmp_path / "config.json"
    assert main(["--config", str(path), "config", "add", "sample-s7-1200", "192.0.2.10",
                 "--fixture", str(FIXTURE), "--port", "102", "--port", "4840"]) == 0
    assert main(["--config", str(path), "sample-s7-1200", "--mode", "full"]) == 0
    return path


async def await_result(app, pilot):
    for _ in range(100):
        if app.last_result is not None:
            return
        await pilot.pause(.02)
    pytest.fail("The synthetic assessment did not finish")


@pytest.mark.parametrize("size", [(80, 24), (100, 30), (120, 40), (160, 50)])
def test_keyboard_first_run_and_responsive_views(tmp_path, monkeypatch, size):
    from src.target_assessment import assess_target
    from src.target_models import PortState

    captured = []

    def fixture_engine(request, **kwargs):
        def connector(address, port, timeout):
            captured.append((str(address), port))
            return PortState.OPEN
        return assess_target(request, connector=connector, **kwargs)

    monkeypatch.setattr("src.tui.assess_target", fixture_engine)
    path = tmp_path / "config.json"
    inbox = tmp_path / "evidence" / "10.2.3.4"
    inbox.mkdir(parents=True)
    (inbox / "inventory.xml").write_text(
        '<nmaprun><host><address addr="10.2.3.4" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="502"><state state="open"/></port></ports></host></nmaprun>'
    )

    async def scenario():
        app = OperatorApp(path)
        async with app.run_test(size=size) as pilot:
            nav = app.query_one("#navigation", Navigation)
            pages = app.query_one("#pages")
            assert app.focused == nav
            assert nav.get_option_at_index(nav.highlighted).id == "assessment"
            assert nav.option_count == 7
            assert "Advanced options" in capture(app, tmp_path, "assessment", size)
            await pilot.press("down", "down", "up", "enter")
            assert pages.current == "progress" and app.focused == nav
            await pilot.press("up", "enter", "right")
            target = app.query_one("#target-ip", Input)
            assert pages.current == "new" and app.focused == target
            await pilot.press(*"10.2.3.40", "left", "delete")
            assert target.value == "10.2.3.4"
            await pilot.press("tab", "enter", "down", "escape")
            mode = app.query_one("#mode", Select)
            assert pages.current == "new" and app.focused == mode and mode.value == "full"
            await pilot.press("enter", "down", "enter")
            assert mode.value == "passive" and app.focused == mode
            await pilot.press("shift+tab", "end")
            assert app.focused == target and target.cursor_position == len(target.value)
            await pilot.press("f1")
            assert isinstance(app.screen, HelpScreen)
            await pilot.press("escape", "enter")
            assert app.focused.id == "decline-scope" and not captured
            assert "Authorize and start" in capture(app, tmp_path, "scope-review", size)
            assert "Edit / decline" in capture(app, tmp_path, "scope-review", size)
            assert app.query_one("#start", Button).region.width >= len("Authorize and start")
            await pilot.press("escape")
            assert app.focused == target and not captured
            assert not load_config(path, allow_missing=True).sessions_path.exists()

            await pilot.press("enter", "tab")
            assert app.focused.id == "start"
            await pilot.press("enter")
            assert pages.current in {"execution", "progress"}
            await await_result(app, pilot)
            assert app.last_result.assessment_state["coverage"]["method"] == "passive"
            assert not captured
            service, = app.last_result.assessment_state["coverage"]["services"]
            assert service["port"] == 502 and service["classification"] == "unidentified"
            visible = capture(app, tmp_path, "assessment-workspace", size)
            assert "Completed" in visible and "Device identity" in visible
            assert any(row["status"] == "skipped" for row in app.last_result.assessment_state["operations"])

            await pilot.press("ctrl+r")
            assert pages.current == "reports" and app.focused.id == "report-scroll"
            await pilot.click("#current-report")
            visible = capture(app, tmp_path, "readable-report", size)
            assert "Execution timeline" in visible and "single_target" not in visible
            scroll = app.query_one("#report-scroll", ReportScroll)
            await pilot.press("tab")
            scroll.focus()
            await pilot.press("pagedown")
            await pilot.pause(.25)
            assert scroll.scroll_y > 0
            await pilot.press("end")
            await pilot.pause(.25)
            assert scroll.scroll_y == scroll.max_scroll_y
            await pilot.press("home", "right")
            assert app.query_one("#report-tabs", TabbedContent).active == "report-evidence"
            await pilot.press("right")
            assert app.query_one("#report-tabs", TabbedContent).active == "report-advanced"
            await pilot.press("left", "left")
            assert app.query_one("#report-tabs", TabbedContent).active == "report-summary"

            await pilot.resize_terminal(65, 24)
            await pilot.pause()
            assert pages.current == "reports" and not nav.display
            await pilot.press("f2")
            assert app.focused.id == "workspace-view"
            await pilot.resize_terminal(*size)
            await pilot.pause()
            assert pages.current == "reports" and nav.display
            await pilot.press("escape")
            assert pages.current == "reports" and app.focused == nav
            await pilot.press("down", "enter", "right")
            assert pages.current == "copilot" and app.focused.id == "chat-input"
            await pilot.press(*"identity", "enter")
            await pilot.press(*"next steps", "enter")
            store = SessionStore(load_config(path, allow_missing=True).sessions_path)
            assert [row["topic"] for row in store.conversation(app.session_id)] == ["identity", "next_steps"]
            assert "Deterministic" in capture(app, tmp_path, "copilot", size)
            footer = str(app.query_one("#keys", Static).renderable)
            assert footer.count("F1 Help") == 1 and len(footer) + 2 <= size[0]
            await pilot.press("ctrl+q")
            assert not app.is_running

    asyncio.run(scenario())


def test_report_labels_old_sessions_and_explicit_raw_export(tmp_path):
    path = seed(tmp_path)
    config = load_config(path)
    stored = SessionStore(config.sessions_path).list()[0]

    async def scenario():
        app = OperatorApp(path)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.press("ctrl+r")
            picker = app.query_one("#report-select", Select)
            picker.focus()
            await pilot.press("enter", "end")
            view = capture(app, tmp_path, "friendly-selector", (80, 24))
            assert "sample-s7-1200" in view
            assert stored["id"] not in view
            await pilot.press("enter")
            assert app.report_path and app.report_path.name.endswith(stored["id"] + ".json")
            await pilot.press("tab")
            app.query_one("#report-scroll", ReportScroll).focus()
            await pilot.press("right")
            evidence = app.query_one("#evidence-items").query(Collapsible).first()
            assert evidence.collapsed
            evidence.query_one("CollapsibleTitle").focus()
            await pilot.press("enter")
            assert not evidence.collapsed
            app.query_one("#evidence-scroll", ReportScroll).focus()
            await pilot.press("right")
            await pilot.click("#raw-report")
            advanced = app.query_one("#report-advanced-data", Static)
            assert "single_target" in str(advanced.renderable)
            await pilot.click("#export-html")
            destination = tmp_path / "readable.html"
            app.screen.query_one("#export-path", Input).value = str(destination)
            await pilot.press("enter")
            html = destination.read_text()
            assert "Executive summary" in html and "<table>" in html and "single_target" not in html
            await pilot.click("#locate-report")
            assert stored["id"] in str(advanced.renderable)
        assert SessionStore(config.sessions_path).get(stored["id"])["id"] == stored["id"]

    asyncio.run(scenario())


def test_report_projection_preserves_confidence_and_escapes_external_evidence(tmp_path):
    path = seed(tmp_path)
    cfg = load_config(path)
    stored = SessionStore(cfg.sessions_path).list()[0]
    report = json.loads((cfg.reports_dir / f"target_assessment_{stored['id']}.json").read_text())
    sections = {section.title: section for section in report_sections(report)}
    assert "simulation" in sections["Executive summary"].paragraphs[0] or "simulated" in sections["Executive summary"].paragraphs[0]
    assert sections["Network observations"].rows[0][3] == "hypothesis"
    assert "LAB-0001" in repr(sections["Advisory applicability"].rows)
    assert not sections["Confirmed findings"].rows
    assert evidence_sections(report)
    report["confirmed_findings"] = [{"title": "<script>external</script>", "severity": "medium"}]
    html = export_report(report, "html")[1]
    assert b"<script>" not in html and b"&lt;script&gt;" in html
    assert json.loads(export_report(report, "json")[1]) == report


def test_normalized_siemens_identity_renders_without_legacy_device():
    source = {"source": "normalized_diagnostic_export", "confidence": "imported"}
    report = {"siemens": {"fields": {
        "product_family": {"value": "siemens_s7_1500", "observations": [source]},
        "product_model": {"value": "Controller_15", "observations": [source]},
        "firmware_version": {"status": "conflicting", "observations": [source]},
    }}}
    sections = {section.title: section for section in report_sections(report)}
    rows = {name: (value, provenance) for name, value, provenance in sections["Device intelligence"].rows}
    assert rows["Device family"][0] == "siemens s7 1500"
    assert rows["Hardware model"] == ("Controller_15", "normalized diagnostic export (imported)")
    assert rows["Firmware version"][0] == "Conflicting sources"


def test_public_scope_renders_full_controls_on_ordinary_terminal(tmp_path):
    async def scenario():
        app = OperatorApp(tmp_path / "config.json")
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.press("ctrl+n", *"8.8.8.8")
            app.query_one("#target-port", Input).value = "102"
            await pilot.press("enter")
            screen = capture(app, tmp_path, "public-scope-preview", (80, 24))
            assert "Authorize public IP" in screen and "Edit / decline" in screen and "TCP/102" in screen
            await pilot.press("enter")
            assert not app.running
            assert not load_config(app.config_path, allow_missing=True).sessions_path.exists()

    asyncio.run(scenario())
