"""Opt-in browser smoke: OTS_WEB_BROWSER=/path/to/chromium python -m pytest ..."""
from dataclasses import replace
import os
from pathlib import Path
from threading import Thread

import pytest

from src.operator_config import RegisteredTarget, load_config
from src.web import LocalServer

ROOT = Path(__file__).resolve().parents[1]


def test_local_dashboard_and_assessment_in_browser(tmp_path):
    browser_path = os.environ.get("OTS_WEB_BROWSER")
    if not browser_path:
        pytest.skip("Set OTS_WEB_BROWSER to an installed Chromium executable")
    sync_api = pytest.importorskip("playwright.sync_api")
    config_path = tmp_path / "config.json"
    cfg = load_config(config_path, allow_missing=True)
    replace(cfg, targets={"sample-s7-1200": RegisteredTarget(
        "192.0.2.10", (102, 4840), str(ROOT / "data/target_fixtures/s7-1200.json")
    )}).store()
    with LocalServer(config_path, 0) as server:
        worker = Thread(target=server.serve_forever)
        worker.start()
        try:
            with sync_api.sync_playwright() as playwright:
                browser = playwright.chromium.launch(executable_path=browser_path, headless=True)
                page = browser.new_page(viewport={"width": 1360, "height": 900}, accept_downloads=True)
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.goto(server.origin + "/#" + server.token)
                sync_api.expect(page.locator("#stat-assets")).to_have_text("1")
                assert "#" not in page.url
                page.locator("nav").get_by_role("button", name="New assessment").click()
                page.get_by_text("Use a saved authorized target", exact=True).click()
                page.select_option("#target", "sample-s7-1200")
                page.select_option("#mode", "full")
                page.get_by_role("button", name="Start saved assessment").click()
                sync_api.expect(page.locator("#session-status")).to_contain_text("simulated")
                assert "102/tcp" in page.locator("#observations").inner_text()
                page.get_by_role("button", name="Ask").click()
                sync_api.expect(page.locator("#answer")).not_to_be_empty()
                assert not errors
                capture = os.environ.get("OTS_CAPTURE_DIR")
                if capture:
                    page.screenshot(path=str(Path(capture) / "web-session.png"), full_page=True)
                page.locator("nav").get_by_role("button", name="Overview").click()
                sync_api.expect(page.locator("#stat-sessions")).to_have_text("1")
                if capture:
                    page.screenshot(path=str(Path(capture) / "web-dashboard.png"), full_page=True)
                page.locator("nav").get_by_role("button", name="Reports").click()
                with page.expect_download() as downloaded:
                    page.get_by_role("button", name="CSV", exact=True).click()
                assert downloaded.value.suggested_filename.endswith(".csv")
                browser.close()
        finally:
            server.shutdown()
            worker.join(timeout=3)
