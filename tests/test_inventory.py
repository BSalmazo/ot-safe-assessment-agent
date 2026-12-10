from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from src.application import assess_inventory
from src.brain import OpenAIAnalysisClient, analyze_findings
from src.cli import main
from src.contracts import DecisionCode, RunStatus
from src.persistence import atomic_write_json

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "data/assets_example.json"
POLICY = ROOT / "config/policy.yaml"


def test_passive_report_and_events(tmp_path):
    events = []
    run = assess_inventory(ASSETS, POLICY, output_dir=tmp_path, emit=events.append)
    assert run.status is RunStatus.SUCCEEDED
    assert run.report_path is not None
    assert [event.status for event in events] == [RunStatus.RUNNING, RunStatus.SUCCEEDED]
    assert all(event.run_id == run.run_id for event in events)
    report = json.loads(run.report_path.read_text())
    assert report["run_id"] == run.run_id
    assert report["summary"]["total_findings"] == 2
    assert report["summary"]["high_priority"] == 1
    assert [row["evidence_id"] for row in report["findings"]] == [1, 2]
    assert all(row["confidence"] == "declared" for row in report["findings"])
    assert report["proofs"] == report["flags"] == report["objectives"] == []


def test_simulation_requires_approval(tmp_path):
    policy = ROOT / "config/policy_simulated_active.yaml"
    denied = assess_inventory(ASSETS, policy, output_dir=tmp_path, simulate_banner=True)
    assert denied.reason == DecisionCode.APPROVAL_REQUIRED
    assert not list(tmp_path.iterdir())
    allowed = assess_inventory(ASSETS, policy, output_dir=tmp_path, simulate_banner=True, approved=True)
    assert allowed.status is RunStatus.SUCCEEDED
    assert json.loads(allowed.report_path.read_text())["summary"]["simulated_banner_checks"] == 2


def test_mixed_inventory_fails_closed(tmp_path):
    assets = tmp_path / "assets.json"
    rows = json.loads(ASSETS.read_text())
    rows[1]["ip"] = "192.0.2.1"
    assets.write_text(json.dumps(rows))
    run = assess_inventory(assets, POLICY, output_dir=tmp_path / "reports")
    assert run.status is RunStatus.DENIED
    assert run.reason == DecisionCode.OUT_OF_SCOPE
    assert not (tmp_path / "reports").exists()


def test_explicit_error_and_cancellation(tmp_path):
    assert assess_inventory(ASSETS, tmp_path / "missing.yaml").reason == DecisionCode.INVALID_SCOPE
    assert assess_inventory(tmp_path / "missing.json", POLICY).reason == "invalid_inventory"
    assert assess_inventory(ASSETS, POLICY, cancelled=lambda: True).status is RunStatus.CANCELLED
    output = tmp_path / "not-a-directory"
    output.touch()
    assert assess_inventory(ASSETS, POLICY, output_dir=output).reason == "report_write_failed"


def test_concurrent_runs_keep_inputs_separate(tmp_path):
    rows = json.loads(ASSETS.read_text())
    assets = []
    for index, row in enumerate(rows):
        path = tmp_path / f"inventory-{index}.json"
        path.write_text(json.dumps([row]))
        assets.append(path)
    with ThreadPoolExecutor(max_workers=8) as pool:
        runs = list(pool.map(lambda p: assess_inventory(p, POLICY, output_dir=tmp_path), assets * 8))
    assert {run.status for run in runs} == {RunStatus.SUCCEEDED}
    assert len({run.run_id for run in runs}) == len(runs)
    assert len({run.report_path for run in runs}) == len(runs)
    for index, run in enumerate(runs):
        report = json.loads(run.report_path.read_text())
        assert report["summary"]["total_findings"] == 1
        assert report["summary"]["high_priority"] == (1 if index % 2 == 0 else 0)


def test_atomic_replace_failure_preserves_previous_json(tmp_path, monkeypatch):
    filename = tmp_path / "report.json"
    atomic_write_json(filename, {"version": 1})
    with pytest.raises(TypeError):
        atomic_write_json(filename, {"invalid": object()})

    def interrupt(*args):
        raise KeyboardInterrupt

    monkeypatch.setattr("src.persistence.os.replace", interrupt)
    with pytest.raises(KeyboardInterrupt):
        atomic_write_json(filename, {"version": 2})
    assert json.loads(filename.read_text()) == {"version": 1}
    assert list(tmp_path.iterdir()) == [filename]


def test_ai_outbound_and_report_have_no_synthetic_secrets(tmp_path, monkeypatch):
    marker = "SYNTHETIC_SECRET_MARKER"
    row = json.loads(ASSETS.read_text())[0] | {"zone": marker, "password": marker}
    assets = tmp_path / "assets.json"
    assets.write_text(json.dumps([row]))
    run = assess_inventory(assets, POLICY, output_dir=tmp_path)
    assert marker not in run.report_path.read_text()
    findings = (replace(run.findings[0], evidence=replace(run.findings[0].evidence, source=marker)),)
    requests = []

    def create(**kwargs):
        requests.append(kwargs)
        return SimpleNamespace(output_text="Evidence 1 is declared.")

    def fake_openai(**kwargs):
        return SimpleNamespace(responses=SimpleNamespace(create=create))

    monkeypatch.setitem(sys.modules, "openai", SimpleNamespace(OpenAI=fake_openai))
    monkeypatch.setenv("OPENAI_API_KEY", marker)
    assert analyze_findings(findings).status == "skipped"
    assert requests == []
    result = analyze_findings(findings, OpenAIAnalysisClient())
    assert result.status == "completed"
    assert marker not in json.dumps(requests)
    assert json.loads(requests[0]["input"])["observations"] == [
        {"evidence_id": 1, "kind": "inventory_risk", "score": run.findings[0].risk_score},
    ]


def test_optional_dependency_absence_and_provider_failure(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("src.diagnostics.find_spec", lambda name: object() if name == "yaml" else None)
    monkeypatch.setattr("src.diagnostics.which", lambda name: None)
    monkeypatch.setattr("src.diagnostics.TSHARK", tmp_path / "absent-tshark")
    monkeypatch.setattr("src.diagnostics.TCPDUMP", (tmp_path / "absent-tcpdump",))
    monkeypatch.setattr("src.diagnostics.nmap_available", lambda: False)
    assert main(["doctor"]) == 0
    diagnostics = json.loads(capsys.readouterr().out)
    assert all(value["status"] == "missing" for value in diagnostics["optional"].values())
    assert assess_inventory(ASSETS, POLICY, output_dir=tmp_path).status is RunStatus.SUCCEEDED
    monkeypatch.setattr("src.diagnostics.find_spec", lambda name: None)
    assert main(["doctor"]) == 1
    monkeypatch.setitem(sys.modules, "yaml", None)
    assert assess_inventory(ASSETS, POLICY, output_dir=tmp_path).reason == "missing_required_dependency"

    class FailingClient:
        def analyze(self, payload):
            raise RuntimeError("SYNTHETIC_SECRET_MARKER")

    assert analyze_findings((), FailingClient()).status == "provider_error"
    assert analyze_findings((), FailingClient()).text is None


def test_import_and_startup_have_no_install_or_network_side_effects():
    code = """
import sys
def guard(event, args):
    if event.startswith("socket.") or event == "subprocess.Popen":
        raise AssertionError(event)
sys.addaudithook(guard)
import agent
import src.agent
import src.brain
assert "yaml" not in sys.modules
assert "openai" not in sys.modules
assert agent.main(["doctor"]) == 0
"""
    process = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True)
    assert process.returncode == 0, process.stderr


def test_legacy_passive_command(tmp_path):
    result = subprocess.run([
        sys.executable, str(ROOT / "src/agent.py"),
        "--assets", str(ASSETS), "--policy", str(POLICY), "--output-dir", str(tmp_path),
    ], cwd=tmp_path, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert Path(result.stdout.strip()).is_file()


def test_budget_expires_before_collection(tmp_path, monkeypatch):
    values = iter((0.0, 60.0))
    monkeypatch.setattr("src.application.monotonic", lambda: next(values))
    run = assess_inventory(ASSETS, POLICY, output_dir=tmp_path)
    assert run.status is RunStatus.DENIED
    assert run.reason == DecisionCode.BUDGET_DENIED
    assert list(tmp_path.iterdir()) == []


def test_openai_adapter_rejects_noncanonical_payload_before_sdk_import(monkeypatch):
    monkeypatch.setitem(sys.modules, "openai", None)
    with pytest.raises(ValueError, match="invalid evidence projection"):
        OpenAIAnalysisClient().analyze(json.dumps({
            "schema_version": 1,
            "observations": [
                {"evidence_id": 1, "kind": "inventory_risk", "score": 5, "extra": "SYNTHETIC_SECRET_MARKER"},
            ],
        }))


def test_analysis_keeps_evidence_ids_for_subsets_and_reordering(tmp_path):
    run = assess_inventory(ASSETS, POLICY, output_dir=tmp_path)
    outbound = []

    class FakeClient:
        def analyze(self, payload):
            outbound.append(json.loads(payload))
            return "Evidence is declared."

    client = FakeClient()
    assert analyze_findings(tuple(reversed(run.findings)), client).status == "completed"
    assert [row["evidence_id"] for row in outbound[0]["observations"]] == [2, 1]
    assert analyze_findings((run.findings[0],) * 2, client).status == "invalid_evidence"
    assert len(outbound) == 1


def test_doctor_reports_installed_tools_without_enabling_them(monkeypatch, capsys):
    monkeypatch.setattr("src.diagnostics.which", lambda name: "/fixture/" + name)
    monkeypatch.setattr("src.diagnostics.nmap_available", lambda: True)
    monkeypatch.setattr("src.diagnostics.isolated_namespace", lambda: False)
    monkeypatch.setattr("src.diagnostics.platform.system", lambda: "Linux")
    monkeypatch.setattr("src.diagnostics.platform.machine", lambda: "aarch64")
    assert main(["doctor"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["platform"] == {"system": "Linux", "architecture": "aarch64", "supported": True}
    assert report["python"]["version"] == ".".join(map(str, sys.version_info[:3]))
    assert report["optional"]["nmap"] == {"status": "installed", "workbench_support": "optional"}
    assert report["features"]["managed_nmap"] == {
        "status": "isolation_required", "requires_explicit_approval": True,
    }
    assert report["optional"]["nuclei"]["workbench_support"] == "unsupported"
    assert report["features"]["network_discovery"]["status"] == "unavailable"
    monkeypatch.setattr("src.diagnostics.platform.machine", lambda: "unknown")
    assert main(["doctor"]) == 1
    assert json.loads(capsys.readouterr().out)["features"]["offline_inventory"]["status"] == "unsupported"


def test_excessively_nested_inventory_reports_failure(tmp_path):
    assets = tmp_path / "nested.json"
    assets.write_text("[" * 5000 + "]" * 5000)
    run = assess_inventory(assets, POLICY, output_dir=tmp_path / "reports")
    assert run.status is RunStatus.FAILED
    assert run.reason == "invalid_inventory"
    assert run.report_path is None
