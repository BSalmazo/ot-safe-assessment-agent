"""Preserve transport scope while making documentary evidence reviews actionable."""
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
import json

from src.assessment_plan import propose
from src.operator_cli import main
from src.target_assessment import assess_target
from src.target_models import Mode
from src.industrial import Protocol
from src.evidence_intake import read_selected
from ipaddress import ip_address

FIXTURES = Path(__file__).resolve().parents[1] / "data/inventory_fixtures"


def test_mode_preview_never_changes_transport_scope():
    summaries = [propose("127.0.0.1", mode).summary for mode in Mode]
    assert len({summary["operation"] for summary in summaries}) == 1
    assert len({summary["mode_scope"] for summary in summaries}) == 3


def test_full_review_uses_current_operational_settings_and_explains_missing_advisory(tmp_path):
    path = tmp_path / "engineering.json"
    path.write_text(json.dumps({
        "schema_version": 1, "target": "127.0.0.1", "records": [
            {"fields": {"manufacturer": "Lab Engineering", "product_family": "Demo Asset", "firmware": "2.0",
                        "security_configuration": "Engineering export records restricted access"},
             "reference": "controlled-review-fixture", "source": "imported", "observed_at": datetime.now(UTC).isoformat()},
        ],
    }))
    request = propose("127.0.0.1", Mode.FULL, offline=True).authorize(True)
    result = assess_target(replace(request, evidence_files=(path,)), output_dir=tmp_path)
    assert result.assessment_state["completed_checks"] == ("configuration_review",)
    state = result.assessment_state
    assert result.observations == ()
    assert [row["status"] for row in state["reviews"]] == ["needs_evidence", "reviewed"]
    assert state["reviews"][1]["references"] == ["acquisition/1"]


def test_passive_modbus_device_identification_produces_only_documented_fields():
    result = read_selected((FIXTURES / "synthetic.pcap",), ip_address("127.0.0.1"), simulated=True)
    identity = result.data["simulated_identity"]
    assert identity["manufacturer"]["value"] is not None
    assert identity["product_code"]["value"] is not None
    assert identity["device_revision"]["value"] is not None
    assert identity["protocol_family"]["value"] == Protocol.MODBUS
    assert identity["firmware"]["value"] is None
    assert result.identity["manufacturer"]["value"] is None


def test_doctor_human_output_and_explicit_json(capsys):
    assert main(["doctor"]) == 0
    human = capsys.readouterr().out
    assert "Core capabilities" in human and "Operational restrictions" in human
    assert main(["doctor", "--format", "json"]) == 0
    assert json.loads(capsys.readouterr().out)["features"]["target_tcp_connect"]["requires_explicit_approval"]


def test_attach_preserves_real_loopback_observation_as_history(tmp_path):
    import socket

    config = tmp_path / "config.json"
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        assert main(["--config", str(config), "127.0.0.1", "--tcp-port", str(port),
                     "--approve", "--format", "json"]) == 0
    from src.operator_config import load_config
    from src.sessions import SessionStore

    cfg = load_config(config, allow_missing=True)
    store = SessionStore(cfg.sessions_path)
    parent = store.list()[0]["id"]
    assert main(["--config", str(config), "127.0.0.1", "--offline", "--evidence",
                 str(FIXTURES / "synthetic.pcap"), "--evidence-simulated", "--link-session", parent,
                 "--format", "json"]) == 0
    child = next(record for record in store.list() if record["parent"] == parent)
    state = store.get(child["id"])["result"]["assessment_state"]
    assert state["coverage"]["current_tcp"] == []
    assert state["coverage"]["history"]["tcp"] == [{"port": port, "state": "open"}]
    assert state["coverage"]["historical_protocols"] == []
