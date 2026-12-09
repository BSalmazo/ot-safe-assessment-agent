from dataclasses import replace
from http.client import HTTPConnection
import json
from pathlib import Path
from threading import Thread
from time import sleep

from src.operator_config import RegisteredTarget, load_config
from src.report_exports import export_report
from src.web import LocalServer

ROOT = Path(__file__).resolve().parents[1]


def test_web_authorization_engine_and_export(tmp_path, monkeypatch):
    from src.target_assessment import assess_target
    from src.target_models import PortState

    seen = []

    def simulate(request, **kwargs):
        def connector(address, port, timeout):
            seen.append((str(address), port))
            return PortState.OPEN
        return assess_target(request, connector=connector if request.live else None, **kwargs)

    monkeypatch.setattr("src.web.assess_target", simulate)
    path = tmp_path / "config.json"
    cfg = load_config(path, allow_missing=True)
    replace(cfg, targets={"sample-s7-1200": RegisteredTarget(
        "192.0.2.10", (102,), str(ROOT / "data/target_fixtures/s7-1200.json")
    )}).store()
    with LocalServer(path, 0) as server:
        worker = Thread(target=server.serve_forever)
        worker.start()
        def request(method, route, body=None, *, auth=True, extra=None):
            headers = dict(extra or {})
            if auth:
                headers["X-OTS-Token"] = server.token
            if body is not None:
                headers["Content-Type"] = "application/json"
            conn = HTTPConnection("127.0.0.1", server.server_port, timeout=5)
            try:
                conn.request(method, route, json.dumps(body) if body is not None else None, headers)
                response = conn.getresponse()
                return response.status, response.read()
            finally:
                conn.close()
        try:
            assert request("GET", "/", auth=False)[0] == 200
            assert request("GET", "/api/sessions", auth=False)[0] == 401
            assert request("GET", "/api/inventory", extra={"Host": "example.test"})[0] == 403
            assert request("POST", "/api/assess", {"target": "sample-s7-1200", "mode": "quick"},
                           extra={"Origin": "https://example.test"})[0] == 403
            assert request("POST", "/api/assess", {"target": "192.0.2.20", "mode": "quick"})[0] == 400
            assert request("GET", "/api/research?source=nvd&cve=CVE-2024-12345")[0] == 200
            code, response = request("POST", "/api/assess", {"target": "sample-s7-1200", "mode": "full"})
            assert code == 202
            identifier = json.loads(response)["id"]
            for _ in range(100):
                _, response = request("GET", "/api/session/" + identifier)
                session = json.loads(response)
                if session["result"]:
                    break
                sleep(.01)
            assert session["status"] == "succeeded"
            assert session["result"]["origin"] == "simulated"
            assert "192.0.2.10" not in repr(session)
            assert request("POST", "/api/chat", {"id": identifier, "topic": "identity"})[0] == 200
            report = session["result"]["report_path"]
            assert request("GET", "/api/reports/export?name=" + report + "&format=html")[0] == 200
            assert request("GET", "/api/reports/export?name=../config.json")[0] == 400

            public = {"target": "8.8.8.8", "mode": "full", "port": 102, "public": False}
            assert request("POST", "/api/plan", public)[0] == 400
            public["public"] = True
            code, response = request("POST", "/api/plan", public)
            assert code == 200 and not seen
            plan = json.loads(response)["id"]
            assert request("POST", "/api/cancel-plan", {"id": plan})[0] == 200
            assert request("POST", "/api/start-plan", {"id": plan, "approved": True})[0] == 400
            assert not seen
            _, response = request("POST", "/api/plan", public)
            plan = json.loads(response)["id"]
            approved = {"id": plan, "approved": True}
            code, response = request("POST", "/api/start-plan", approved)
            assert code == 202
            assert request("POST", "/api/start-plan", approved)[0] == 400
            new_session = json.loads(response)["id"]
            for _ in range(100):
                _, response = request("GET", "/api/session/" + new_session)
                if json.loads(response)["result"]:
                    break
                sleep(.01)
            assert json.loads(response)["status"] == "succeeded"
            assert seen == [("8.8.8.8", 102)]
        finally:
            server.shutdown()
            worker.join(timeout=3)


def test_exports_escape_html_and_spreadsheet_formula():
    report = {"run_id": "=1+1", "findings": ["<script>test</script>"]}
    assert b"<script>" not in export_report(report, "html")[1]
    assert b"'=1+1" in export_report(report, "csv")[1]
