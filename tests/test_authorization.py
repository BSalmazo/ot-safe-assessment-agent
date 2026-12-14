from dataclasses import replace
from importlib import import_module
import json
from ipaddress import ip_address
import socket
import subprocess

import pytest

from src.authorization import AuthorizationError, assess_destination, authorize, scope_from_policy
from src.cli import inventory_main, main
from src.contracts import Asset, DecisionCode, Operation, Profile


def policy():
    return {
        "mode": "ot_passive",
        "scope": {"allowed_assets": ["plc"], "allowed_subnets": ["192.0.2.0/24"]},
        "allowed_actions": ["passive_inventory_parse", "ot_read_only", "safe_banner_check"],
        "network": {"timeout_ms": 1000},
    }


@pytest.fixture
def no_io(monkeypatch):
    attempted = []

    def spy(*args, **kwargs):
        attempted.append(True)
        raise AssertionError("unexpected external I/O")

    for name in ("getaddrinfo", "create_connection", "socket"):
        monkeypatch.setattr(socket, name, spy)
    monkeypatch.setattr(subprocess, "Popen", spy)
    yield spy
    assert attempted == []


@pytest.mark.parametrize("patch", [
    {"scope": None},
    {"scope": {"allowed_assets": [], "allowed_subnets": ["192.0.2.0/24"]}},
    {"scope": {"allowed_assets": ["plc"], "allowed_subnets": ["192.0.2.1/24"]}},
    {"allowed_actions": "passive_inventory_parse"},
    {"network": {"timeout_ms": True}},
    {"passive_only": False},
])
def test_bad_policy_is_rejected(patch):
    with pytest.raises(ValueError):
        scope_from_policy(policy() | patch)


def test_typed_authorization():
    scope = scope_from_policy(policy())
    asset = Asset("plc", ip_address("192.0.2.1"))
    assert authorize(None, Operation.INVENTORY, asset).code == DecisionCode.INVALID_SCOPE
    assert authorize(scope, Operation.INVENTORY, asset).allowed
    assert authorize(scope, Operation.SIMULATED_BANNER, asset, approved=True).code == DecisionCode.OPERATION_DENIED
    assert authorize(scope, Operation.OT_READ_ONLY, asset, approved=True).code == DecisionCode.OPERATION_DENIED
    assert authorize(scope, Operation.INVENTORY, Asset("other", asset.address)).code == DecisionCode.OUT_OF_SCOPE
    legacy = scope_from_policy(policy() | {"mode": "legacy_lab", "passive_only": False})
    assert authorize(legacy, Operation.INVENTORY, asset, approved=True).code == DecisionCode.OPERATION_DENIED


@pytest.mark.parametrize(("url", "effective", "previous", "timeout", "remaining", "expected"), [
    ("https://192.0.2.1/", "192.0.2.1", None, 100, 500, DecisionCode.NETWORK_DISABLED),
    ("https://192.0.2.1/", "192.0.2.1", "https://192.0.2.1/other", 100, 500, DecisionCode.NETWORK_DISABLED),
    ("https://192.0.2.1/", "198.51.100.1", None, 100, 500, DecisionCode.INVALID_DESTINATION),
    ("https://192.0.2.2/", "192.0.2.2", None, 100, 500, DecisionCode.OUT_OF_SCOPE),
    ("https://example.invalid/", "192.0.2.1", None, 100, 500, DecisionCode.INVALID_DESTINATION),
    ("https://name@192.0.2.1/", "192.0.2.1", None, 100, 500, DecisionCode.INVALID_DESTINATION),
    ("http://192.0.2.1/", "192.0.2.1", "https://192.0.2.1/", 100, 500, DecisionCode.REDIRECT_DENIED),
    ("https://192.0.2.1:444/", "192.0.2.1", "https://192.0.2.1/", 100, 500, DecisionCode.REDIRECT_DENIED),
    ("https://192.0.2.1/", "192.0.2.1", None, 1001, 2000, DecisionCode.BUDGET_DENIED),
    ("https://192.0.2.1/", "192.0.2.1", None, 100, 99, DecisionCode.BUDGET_DENIED),
])
def test_destination_and_redirect_doubles(url, effective, previous, timeout, remaining, expected, no_io):
    decision = assess_destination(
        scope_from_policy(policy() | {"mode": "ot_assessment", "passive_only": False}),
        Asset("plc", ip_address("192.0.2.1")), url, effective,
        operation=Operation.OT_READ_ONLY, previous_url=previous, timeout_ms=timeout, remaining_ms=remaining,
    )
    assert decision.code == expected


def test_legacy_cli_denies_before_any_io(no_io, capsys):
    assert main(["example.invalid", "--skip-preflight", "--auto", "--aggressive"]) == 3
    payload = json.loads(capsys.readouterr().err)
    assert payload["status"] == "unavailable"
    assert payload["reason"] == "network_disabled"
    assert payload["prerequisites"] and payload["planned_phase"]
    for operation in ("--run-proof", "--capture-flags", "--run-objectives"):
        assert inventory_main(["--assets", "missing", "--policy", "missing", operation]) == 3
        assert '"report_path": null' in capsys.readouterr().err


@pytest.mark.parametrize(("module", "function", "args"), [
    ("connectivity", "ping_target", ("example.invalid",)),
    ("connectivity", "tcp_port_open", ("example.invalid", 102)),
    ("nmap_scan", "_run_nmap", ([],)),
    ("recon", "_fetch", ("https://example.invalid",)),
    ("web_assessment", "_fetch_headers", ("https://example.invalid",)),
    ("web_assessment", "run_whatweb", ("https://example.invalid", "asset")),
    ("web_assessment", "run_nuclei", ("https://example.invalid", "asset")),
    ("objective_engine", "_fetch_text", ("https://example.invalid",)),
    ("objective_engine", "_fetch_bytes", ("https://example.invalid",)),
    ("objective_engine", "ftp_objectives", ({},)),
    ("objective_engine", "artifact_credential_objectives", ({},)),
    ("objective_engine", "_ssh_connect", ("example.invalid", "synthetic", "synthetic")),
    ("objective_engine", "_ssh_run", (object(), "synthetic")),
    ("ctf_engine", "capture_flag", ({},)),
    ("proof_engine", "run_lab_proof", ({},)),
    ("cve_research", "_nvd_lookup", ("synthetic",)),
    ("cve_research", "_searchsploit", ("synthetic",)),
    ("auto_agent", "_fetch_url", ("https://example.invalid",)),
    ("auto_agent", "_post_json", ("https://example.invalid", {})),
    ("auto_agent", "_fetch_authenticated", ("https://example.invalid", {})),
    ("auto_agent", "_run_action", (None, {})),
    ("auto_agent", "run_auto_loop", ({}, "example.invalid", [])),
])
def test_direct_legacy_transport_denies(module, function, args, monkeypatch):
    adapter = import_module(f"src.{module}")
    # Imports precede socket replacement so standard-library class definitions remain valid.
    attempted = []

    def spy(*args, **kwargs):
        attempted.append(True)
        raise AssertionError("unexpected external I/O")

    for name in ("getaddrinfo", "create_connection", "socket"):
        monkeypatch.setattr(socket, name, spy)
    monkeypatch.setattr(subprocess, "Popen", spy)
    if hasattr(adapter, "urlopen"):
        monkeypatch.setattr(adapter, "urlopen", spy)
    with pytest.raises(AuthorizationError, match="network_disabled"):
        getattr(adapter, function)(*args)
    assert attempted == []


def test_missing_scope_fails_closed_in_cli(tmp_path, capsys, no_io):
    missing = tmp_path / "policy.yaml"
    missing.write_text("scope: null\n")
    assert inventory_main(["--assets", "unused.json", "--policy", str(missing)]) == 3
    assert '"reason": "invalid_scope"' in capsys.readouterr().err


@pytest.mark.parametrize(("profile", "permitted"), [
    (Profile.OFFLINE_ANALYSIS, {Operation.INVENTORY, Operation.SIMULATED_BANNER}),
    (Profile.NETWORK_DISCOVERY, {Operation.NETWORK_DISCOVERY, Operation.TCP_CONNECT}),
    (Profile.OT_ASSESSMENT, {Operation.INVENTORY, Operation.OT_READ_ONLY}),
    (Profile.AUTHORIZED_LAB, {Operation.LAB_NETWORK}),
    (Profile.WEB_API_ASSESSMENT, {Operation.WEB_API_NETWORK}),
])
def test_profile_isolation_even_with_overbroad_allowlist(profile, permitted, no_io):
    scope = scope_from_policy(policy() | {
        "mode": profile.value, "passive_only": False, "allowed_actions": list(Operation),
    })
    asset = Asset("plc", ip_address("192.0.2.1"))
    for operation in Operation:
        decision = authorize(scope, operation, asset, approved=True)
        if operation not in permitted:
            assert decision.code == DecisionCode.OPERATION_DENIED
        elif operation in {Operation.INVENTORY, Operation.SIMULATED_BANNER}:
            assert decision.allowed
        else:
            assert decision.code == DecisionCode.NETWORK_DISABLED


def test_invalid_typed_scope_and_default_ot_are_denied(no_io):
    config = policy()
    del config["mode"]
    scope = scope_from_policy(config | {"allowed_actions": list(Operation)})
    asset = Asset("plc", ip_address("192.0.2.1"))
    assert scope.profile is Profile.OT_ASSESSMENT
    assert authorize(scope, Operation.OT_READ_ONLY, asset, approved=True).code == DecisionCode.OPERATION_DENIED
    assert authorize(replace(scope, profile="unknown"), Operation.INVENTORY, asset).code == DecisionCode.INVALID_SCOPE


def test_legacy_chat_and_discovery_explain_restoration(no_io, capsys):
    for arguments, expected in (
        (["example.invalid", "--chat"], "brain_chat"),
        (["legacy", "network_discovery"], "network_discovery"),
    ):
        assert main(arguments) == 3
        payload = json.loads(capsys.readouterr().err)
        assert payload["feature"] == expected
        assert payload["status"] == "unavailable"
        assert payload["message"] and payload["reason"] and payload["prerequisites"] and payload["planned_phase"]
        assert "example.invalid" not in json.dumps(payload)
