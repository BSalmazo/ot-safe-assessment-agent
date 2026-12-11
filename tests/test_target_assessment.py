from dataclasses import replace
from ipaddress import ip_address
import json
from pathlib import Path
import socket
import subprocess
import sys

import pytest

from src.cli import main
from src.contracts import Profile, RunStatus
from src.target_assessment import assess_target
from src.target_models import FollowUp, Mode, Origin, PortState, TargetRequest

ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "config/policy_target_fixture.yaml"
FIXTURES = ROOT / "data/target_fixtures"


def fixture_request():
    return TargetRequest("192.0.2.10", "sample-s7-1200", POLICY, (102, 4840),
                         Profile.OT_ASSESSMENT, Mode.FULL, FIXTURES / "s7-1200.json")


def live_request(tmp_path, port=18080):
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({
        "mode": "network_discovery",
        "passive_only": False,
        "allowed_actions": ["tcp_connect"],
        "network": {"timeout_ms": 3000},
        "scope": {
            "allowed_subnets": ["127.0.0.1/32"],
            "allowed_assets": ["test"],
            "tcp_targets": [{"asset_id": "test", "ip": "127.0.0.1", "ports": [port]}],
        },
    }))
    return TargetRequest("127.0.0.1", "test", policy, (port,), Profile.NETWORK_DISCOVERY,
                         live=True, approved=True)


def test_fixture_cli_logs_progress_and_writes_normalized_report(tmp_path):
    process = subprocess.run([
        sys.executable, str(ROOT / "agent.py"), "assess", "192.0.2.10", "--asset-id", "sample-s7-1200",
        "--policy", str(POLICY), "--fixture", str(FIXTURES / "s7-1200.json"),
        "--port", "102", "--port", "4840", "--mode", "full", "--events",
        "--output-dir", str(tmp_path),
    ], capture_output=True, text=True, check=True)
    assert "Assessment succeeded · simulated · full" in process.stdout
    assert "protocol hypothesis: iso_on_tcp_or_s7" in process.stdout
    assert "LAB-0001 (hypothesis)" in process.stdout
    report_path = Path(process.stdout.rsplit("Report: ", 1)[1].strip())
    report = json.loads(report_path.read_text())
    events = [json.loads(line) for line in process.stderr.splitlines()]
    assert [event["stage"] for event in events if event["stage"] != "activity"] == ["validating", "authorized", "observation", "observation", "finished"]
    assert {event["run_id"] for event in events} == {report["run_id"]}
    assert report["connectivity"] == "not_live_tested"
    assert report["observations"][0]["protocol_hint_confidence"] == "hypothesis"
    assert report["observations"][1]["protocol_hint"] is None
    assert report["confirmed_findings"] == []
    assert "192.0.2.10" not in report_path.read_text()


@pytest.mark.parametrize(("filename", "target", "asset", "port", "candidate"), [
    ("s7-1200.json", "192.0.2.10", "sample-s7-1200", 102, "LAB-0001"),
    ("s7-1500.json", "192.0.2.15", "sample-s7-1500", 102, "LAB-0002"),
    ("plcsim.json", "192.0.2.20", "sample-plcsim", 102, "LAB-0003"),
    ("other-industrial.json", "192.0.2.30", "sample-other", 502, None),
])
def test_device_fixtures_and_exact_advisories(tmp_path, filename, target, asset, port, candidate):
    request = replace(fixture_request(), target=target, asset_id=asset, fixture=FIXTURES / filename, ports=(port,))
    result = assess_target(request, output_dir=tmp_path)
    assert result.run.status is RunStatus.SUCCEEDED
    assert result.advisories == ((candidate,) if candidate else ())
    assert result.device is not None and result.device.origin is Origin.SIMULATED


@pytest.mark.parametrize(("patch", "reason"), [
    ({"approved": False}, "approval_required"),
    ({"ports": (18080, 18081)}, "out_of_scope"),
    ({"target": "localhost"}, "invalid_target_request"),
    ({"target": "127.0.0.2"}, "out_of_scope"),
    ({"asset_id": "wrong"}, "out_of_scope"),
    ({"profile": Profile.AUTHORIZED_LAB}, "profile_mismatch"),
    ({"checks": (FollowUp.CONFIGURATION_REVIEW,)}, "invalid_check_selection"),
])
def test_entire_plan_is_authorized_before_any_io(tmp_path, monkeypatch, patch, reason):
    calls = []

    def spy(*args, **kwargs):
        calls.append(args)
        raise AssertionError("unexpected network I/O")

    monkeypatch.setattr(socket, "socket", spy)
    monkeypatch.setattr(socket, "getaddrinfo", spy)
    result = assess_target(replace(live_request(tmp_path), **patch), output_dir=tmp_path / "reports",
                           connector=spy)
    assert result.run.status is RunStatus.DENIED
    assert result.run.reason == reason
    assert calls == []
    assert not (tmp_path / "reports").exists()


def test_loopback_performs_real_tcp_without_sending_bytes(tmp_path, monkeypatch):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(2)
        port = listener.getsockname()[1]

        def no_dns(*args, **kwargs):
            raise AssertionError("unexpected lookup")

        monkeypatch.setattr(socket, "getaddrinfo", no_dns)
        result = assess_target(live_request(tmp_path, port), output_dir=tmp_path)
        with listener.accept()[0] as peer:
            peer.settimeout(2)
            assert peer.recv(1) == b""
    assert result.origin is Origin.LIVE
    assert result.run.status is RunStatus.SUCCEEDED
    assert result.observations[0].state is PortState.OPEN
    assert result.device is None
    report = json.loads(result.run.report_path.read_text())
    assert report["connectivity"] == "tcp_reachable"
    assert report["confirmed_findings"] == []


def test_mocked_connector_is_simulated_and_timeout_is_partial(tmp_path):
    def timeout(address, port, seconds):
        assert address == ip_address("127.0.0.1")
        assert port == 18080
        assert 0 < seconds <= 2
        raise TimeoutError

    result = assess_target(live_request(tmp_path), output_dir=tmp_path, connector=timeout)
    assert result.origin is Origin.SIMULATED
    assert result.run.status is RunStatus.PARTIAL
    assert result.observations[0].state is PortState.TIMED_OUT
    report = json.loads(result.run.report_path.read_text())
    assert report["capabilities"]["tcp_connect"] == "mocked"
    assert report["connectivity"] == "not_live_tested"


def test_budget_stops_additional_live_attempts(tmp_path, monkeypatch):
    request = live_request(tmp_path)
    times = iter((0.0, 0.1, 3.1))
    monkeypatch.setattr("src.target_assessment.monotonic", lambda: next(times))
    result = assess_target(request, output_dir=tmp_path, connector=lambda *args: pytest.fail("unexpected connect"))
    assert result.run.status is RunStatus.PARTIAL
    assert result.run.reason == "budget_exhausted"
    assert result.observations == ()


def test_imported_evidence_never_matches_synthetic_advisory(tmp_path):
    fixture = json.loads((FIXTURES / "s7-1200.json").read_text())
    fixture["origin"] = "imported"
    path = tmp_path / "imported.json"
    path.write_text(json.dumps(fixture))
    catalog = tmp_path / "catalog.json"
    catalog.write_text(json.dumps([
        {"id": "CVE-2099-0001", "family": "siemens_s7_1200", "firmware": "4.4.0"},
        {"id": "LAB-0001", "family": "siemens_s7_1200", "firmware": "4.4.0"},
        {"id": "CVE-2099-0002", "family": "siemens_s7_1200", "firmware": "4.4.1"},
    ]))
    request = replace(fixture_request(), fixture=path, advisory_catalog=catalog)
    result = assess_target(request, output_dir=tmp_path)
    assert result.origin is Origin.IMPORTED
    assert result.advisories == ("CVE-2099-0001",)
    assert json.loads(result.run.report_path.read_text())["confirmed_findings"] == []


def test_interactive_selection_after_review_is_deduplicated(tmp_path):
    def select(observations, device):
        assert observations[0].protocol_hint == "iso_on_tcp_or_s7"
        assert device.firmware == "4.4.0"
        return (FollowUp.CONFIGURATION_REVIEW, FollowUp.CONFIGURATION_REVIEW)

    request = replace(fixture_request(), mode=Mode.INTERACTIVE)
    result = assess_target(request, output_dir=tmp_path, select_checks=select)
    assert result.advisories == ()
    assert [item.code for item in result.recommendations].count("review_configuration") == 1
    assert json.loads(result.run.report_path.read_text())["checks"] == ["configuration_review"]


def test_missing_observation_is_not_refusal(tmp_path):
    result = assess_target(replace(fixture_request(), ports=(102, 502)), output_dir=tmp_path)
    assert result.run.status is RunStatus.PARTIAL
    assert result.observations[1].state is PortState.NOT_OBSERVED
    assert result.observations[1].protocol_hint is None


def test_unavailable_legacy_cli_remains_blocked(capsys):
    assert main(["192.0.2.10", "--aggressive"]) == 3
    assert json.loads(capsys.readouterr().err)["status"] == "unavailable"


def test_public_endpoint_cannot_be_authorized(tmp_path):
    request = live_request(tmp_path)
    policy = json.loads(request.policy_path.read_text())
    policy["scope"]["allowed_subnets"] = ["192.0.2.0/24"]
    policy["scope"]["tcp_targets"][0]["ip"] = "192.0.2.10"
    request.policy_path.write_text(json.dumps(policy))
    denied = assess_target(replace(request, target="192.0.2.10"), output_dir=tmp_path,
                           connector=lambda *args: pytest.fail("unexpected connect"))
    assert denied.run.status is RunStatus.DENIED
    assert denied.run.reason == "invalid_scope"


def test_transport_rechecks_change_window(tmp_path, monkeypatch):
    from datetime import datetime
    from src.authorization import AuthorizationError, scope_from_policy
    from src.contracts import Asset
    from src.tcp_observer import observe_tcp

    request = live_request(tmp_path)
    config = json.loads(request.policy_path.read_text())
    config["change_window"] = {"enabled": True, "start": "00:00", "end": "00:01"}

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 12, 9, 12, 0, tzinfo=tz)

    monkeypatch.setattr("src.authorization.datetime", Clock)
    with pytest.raises(AuthorizationError, match="outside_window"):
        observe_tcp(scope_from_policy(config), Asset("test", ip_address("127.0.0.1")), 18080,
                    approved=True, timeout_ms=10, remaining_ms=10,
                    connector=lambda *args: pytest.fail("unexpected connect"))


@pytest.mark.parametrize(("enabled", "subnet", "status"), [
    (False, "93.184.216.34/32", RunStatus.DENIED),
    (True, "93.184.216.0/24", RunStatus.DENIED),
    (True, "93.184.216.34/32", RunStatus.SUCCEEDED),
])
def test_public_address_requires_opt_in_and_exact_scope(tmp_path, monkeypatch, enabled, subnet, status):
    request = live_request(tmp_path)
    policy = json.loads(request.policy_path.read_text())
    policy["scope"]["allowed_subnets"] = [subnet]
    policy["scope"]["tcp_targets"][0]["ip"] = "93.184.216.34"
    policy["network"]["allow_public_tcp"] = enabled
    request.policy_path.write_text(json.dumps(policy))
    monkeypatch.setattr(socket, "socket", lambda *args: pytest.fail("unexpected public network call"))
    calls = []

    def fixture(address, port, timeout):
        calls.append((str(address), port))
        return PortState.OPEN

    result = assess_target(replace(request, target="93.184.216.34"), output_dir=tmp_path, connector=fixture)
    assert result.run.status is status
    assert calls == ([("93.184.216.34", 18080)] if status is RunStatus.SUCCEEDED else [])
    if calls:
        assert result.origin is Origin.SIMULATED


def test_adaptive_state_preserves_unknown_and_imported_identity(tmp_path):
    request = live_request(tmp_path, 102)
    identity = tmp_path / "identity.json"
    identity.write_text(json.dumps({
        "target": "127.0.0.1", "asset_id": "test", "origin": "imported",
        "device": {"family": "siemens_s7_1500", "cpu_model": "Declared CPU", "firmware": "2.9.4"},
    }))
    events = []
    result = assess_target(replace(request, identity_evidence=identity, mode=Mode.FULL),
                           output_dir=tmp_path, connector=lambda *args: PortState.OPEN, emit=events.append)
    facts = result.assessment_state["facts"]
    assert any(row["field"] == "cpu_model" and row["confidence"] == "declared"
               and row["source"] == "imported" for row in facts)
    assert any(row["field"] == "protocol_hint" and row["confidence"] == "suspected" for row in facts)
    assert "manufacturer" in result.assessment_state["missing_information"]
    assert "configuration_review" in result.assessment_state["blocked_checks"]
    assert [item for item in events if item.stage != "activity"][-2].assessment_state["facts"] == facts
    assert any(item.operation and item.operation["tool"] == "Supplied connector"
               and item.operation["status"] == "completed" for item in events)
    saved_state = json.loads(result.run.report_path.read_text())["assessment_state"]
    assert saved_state == json.loads(json.dumps(result.assessment_state))
    assert saved_state["completed_checks"] == ["firmware_advisories"]



def test_invalid_identity_is_rejected_before_connection(tmp_path):
    request = live_request(tmp_path, 102)
    identity = tmp_path / "identity.json"
    identity.write_text('{"target":"127.0.0.2","asset_id":"test","origin":"imported"}')
    result = assess_target(replace(request, identity_evidence=identity), output_dir=tmp_path,
                           connector=lambda *args: pytest.fail("unexpected TCP connection"))
    assert result.run.reason == "invalid_evidence_input"
