import json
from pathlib import Path
import socket
import subprocess
import sys

import pytest

from src.operator_cli import main
from src.operator_config import ConfigError, load_config

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "data/target_fixtures/s7-1200.json"


def register(path):
    assert main([
        "--config", str(path), "config", "add", "sample-s7-1200", "192.0.2.10",
        "--fixture", str(FIXTURE), "--port", "102", "--port", "4840",
    ]) == 0


def test_registration_shortcut_plain_and_json(tmp_path, capsys):
    path = tmp_path / "config.json"
    register(path)
    capsys.readouterr()
    assert main(["--config", str(path), "sample-s7-1200"]) == 0
    captured = capsys.readouterr()
    assert "OT Safe Assessment Agent" in captured.out
    assert "192.0.2.10 · ot_assessment · authorized" in captured.out
    assert "simulated" in captured.out and "protocol hypothesis" in captured.out
    assert "Authorized · 2 port(s) in scope" in captured.err
    assert main(["--config", str(path), "assess", "192.0.2.10", "--format", "json", "--mode", "full"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["origin"] == "simulated"
    assert result["authorized"]
    assert result["observations"][0]["protocol_hint_confidence"] == "hypothesis"
    assert result["advisory_candidates"][0]["id"] == "LAB-0001"
    assert result["confirmed_findings"] == []
    assert Path(result["report_path"]).is_file()
    assert main(["--config", str(path), "--format", "json", "reports"]) == 0
    names = json.loads(capsys.readouterr().out)
    assert len(names) == 2
    assert main(["--config", str(path), "reports", "--show", names[0]]) == 0
    assert json.loads(capsys.readouterr().out)["origin"] == "simulated"


@pytest.mark.parametrize("configured", [True, False])
def test_unregistered_address_has_no_assessment_io(tmp_path, monkeypatch, capsys, configured):
    path = tmp_path / "config.json"
    if configured:
        register(path)
        capsys.readouterr()

    def forbid(*args, **kwargs):
        pytest.fail("unexpected network operation")

    monkeypatch.setattr(socket, "socket", forbid)
    monkeypatch.setattr(socket, "getaddrinfo", forbid)
    assert main(["--config", str(path), "--format", "json", "127.0.0.1"]) == 3
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "blocked"
    assert "Authorization is required" in result["reason"]
    assert not (tmp_path / "reports").exists()


def test_register_approved_endpoint_once_then_validate_scope(tmp_path, capsys, monkeypatch):
    path = tmp_path / "config.json"
    assert main(["--config", str(path), "config", "add", "lab", "127.0.0.1",
                 "--authorize-live", "--port", "1234"]) == 0
    capsys.readouterr()
    # Configuration binds both the IP and exact port list, and carries approval
    # only for this registration.
    request = load_config(path).request("lab")
    assert request.approved and request.live and request.ports == (1234,)
    assert request.inline_policy["scope"]["tcp_targets"] == [
        {"asset_id": "lab", "ip": "127.0.0.1", "ports": [1234]},
    ]
    monkeypatch.setattr(socket, "socket", lambda *args: pytest.fail("must not expand stored scope"))
    assert main(["--config", str(path), "lab", "--port", "1235"]) == 3
    assert "Explicit assessment needs" in capsys.readouterr().err


def test_schema_rejects_secret_fields_and_public_live_targets(tmp_path, capsys):
    path = tmp_path / "config.json"
    path.write_text('{"schema_version":1,"preferences":{"api_key":"SYNTHETIC_SECRET"},"targets":{}}')
    assert main(["--config", str(path), "config", "show"]) == 3
    assert "SYNTHETIC_SECRET" not in capsys.readouterr().err
    with pytest.raises(ConfigError):
        load_config(path)
    path.unlink()
    assert main(["--config", str(path), "config", "add", "lab", "192.0.2.10",
                 "--authorize-live", "--port", "102"]) == 3
    assert not path.exists()


def test_explicit_target_command_still_works_without_operator_config(tmp_path, capsys):
    assert main([
        "--config", str(tmp_path / "missing.json"), "assess", "192.0.2.10",
        "--asset-id", "sample-s7-1200", "--policy", str(ROOT / "config/policy_target_fixture.yaml"),
        "--fixture", str(FIXTURE), "--port", "102", "--output-dir", str(tmp_path),
    ]) == 0
    assert "Report:" in capsys.readouterr().out


def test_ui_module_is_lazy_and_missing_optional_dependency_is_clear():
    code = """
import sys
class DenyUI:
    def find_spec(self, name, *args):
        if name.split(".")[0] in {"textual", "rich"}:
            raise ModuleNotFoundError(name, name=name)
sys.meta_path.insert(0, DenyUI())
from src.operator_cli import main
assert main(["doctor"]) == 0
assert "textual" not in sys.modules and "rich" not in sys.modules
assert main(["tui"]) == 3
"""
    result = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert "optional extra" in result.stderr


def test_registered_live_shortcut_is_limited_and_revocable(tmp_path, capsys):
    path = tmp_path / "config.json"
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(2)
        port = listener.getsockname()[1]
        assert main(["--config", str(path), "config", "add", "loopback", "127.0.0.1",
                     "--authorize-live", "--port", str(port)]) == 0
        capsys.readouterr()
        assert main(["--config", str(path), "--format", "json", "loopback"]) == 0
        assert json.loads(capsys.readouterr().out)["origin"] == "live"
        with listener.accept()[0] as peer:
            peer.settimeout(2)
            assert peer.recv(1) == b""
    assert main(["--config", str(path), "config", "remove", "loopback"]) == 0
    assert main(["--config", str(path), "loopback"]) == 3


def test_web_launcher_and_state_explanation(tmp_path, capsys, monkeypatch):
    opened = []
    monkeypatch.setattr("src.web.serve", lambda path, port: opened.append((path, port)))
    assert main(["--config", str(tmp_path / "config.json"), "web", "--port", "9876"]) == 0
    assert opened == [(tmp_path / "config.json", 9876)]
    path = tmp_path / "config.json"
    register(path)
    capsys.readouterr()
    assert main(["--config", str(path), "--format", "json", "sample-s7-1200"]) == 0
    result = json.loads(capsys.readouterr().out)
    report = Path(result["report_path"]).name
    assert main(["--config", str(path), "reports", "--show", report, "--explain", "identity"]) == 0
    assert "Independent device identity validation is unavailable" in capsys.readouterr().out


def test_first_run_preview_and_authorized_loopback(tmp_path, capsys):
    from src.sessions import SessionStore

    path = tmp_path / "config.json"
    cfg = load_config(path, allow_missing=True)
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(1)
        port = listener.getsockname()[1]
        args = ["--config", str(path), "assess", "127.0.0.1", "--tcp-port", str(port), "--format", "json"]
        assert main([*args, "--review"]) == 0
        assert json.loads(capsys.readouterr().out)["tcp_ports"] == [port]
        assert not cfg.sessions_path.exists()
        assert main([*args, "--approve", "--events"]) == 0
        console = capsys.readouterr()
        result = json.loads(console.out)
        assert result["origin"] == "live"
        assert all(json.loads(line)["run_id"] == result["run_id"] for line in console.err.splitlines())
        connection, _ = listener.accept()
        with connection:
            connection.settimeout(1)
            assert connection.recv(1) == b""
    assert SessionStore(cfg.sessions_path).assets()[0]["alias"].startswith("target-")
    assert not path.exists()
