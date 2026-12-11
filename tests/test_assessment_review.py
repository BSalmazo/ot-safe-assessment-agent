"""Preserve transport scope while making documentary evidence reviews actionable."""
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
import json
import socket

from src.adaptive_state import Question, explain

from src.assessment_plan import propose
from src.operator_cli import main
from src.target_assessment import assess_target
from src.target_models import Mode
from src.industrial import Protocol
from src.evidence_intake import read_selected
from src.operator_config import load_config
from src.sessions import SessionStore
from src.stored_evidence import reviewed_projection
from ipaddress import ip_address

FIXTURES = Path(__file__).resolve().parents[1] / "data/inventory_fixtures"


def test_mode_preview_never_changes_transport_scope():
    summaries = [propose("127.0.0.1", mode).summary for mode in Mode]
    assert len({summary["operation"] for summary in summaries if summary["mode"] != "lab"}) == 1
    assert len({summary["mode_scope"] for summary in summaries}) == len(Mode)


def test_full_review_uses_current_operational_settings_and_explains_missing_advisory(tmp_path):
    path = tmp_path / "engineering.json"
    path.write_text(json.dumps({
        "schema_version": 1, "target": "127.0.0.1", "records": [
            {"fields": {"manufacturer": "Lab Engineering", "product_family": "Demo Asset", "firmware": "2.0",
                        "security_configuration": "Engineering export records restricted access"},
             "reference": "controlled-review-fixture", "source": "imported", "observed_at": datetime.now(UTC).isoformat()},
        ],
    }))
    request = propose("127.0.0.1", Mode.FULL, offline=True, selected_evidence=True).authorize(True)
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
    config = tmp_path / "config.json"
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        assert main(["--config", str(config), "127.0.0.1", "--tcp-port", str(port),
                     "--approve", "--format", "json"]) == 0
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


def test_ip_first_reuses_exact_target_inventory_and_advisory_after_scope_approval(tmp_path, capsys):
    config = tmp_path / "config.json"
    now = datetime.now(UTC)
    evidence = tmp_path / "engineering.json"
    evidence.write_text(json.dumps({
        "schema_version": 1, "target": "127.0.0.1",
        "records": [{"fields": {"manufacturer": "Example Controls", "hardware_model": "EC 100", "firmware": "1.0"},
                     "reference": "controlled-review-fixture", "source": "imported", "observed_at": now.isoformat()}],
    }))
    advisory = tmp_path / "cve.json"
    advisory.write_text(json.dumps({
        "dataType": "CVE_RECORD", "dataVersion": "5.1",
        "cveMetadata": {"cveId": "CVE-2099-11111", "state": "PUBLISHED"},
        "containers": {"cna": {"affected": [{"vendor": "Example Controls", "product": "EC 100",
                                             "versions": [{"version": "1.0", "status": "affected"}]}]}},
    }))
    inventory = tmp_path / "inventory.xml"
    inventory.write_text("""<nmaprun><host><address addr="127.0.0.1" addrtype="ipv4"/>
      <ports><port protocol="tcp" portid="502"><state state="open"/><service name="modbus" method="table"/></port>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" method="probed"/></port>
      <port protocol="udp" portid="12000"><state state="open|filtered"/></port></ports>
      </host></nmaprun>""")
    args = ["--config", str(config), "127.0.0.1", "--format", "json"]
    assert main(args + ["--offline", "--evidence", str(evidence), "--evidence", str(advisory),
                        "--evidence", str(inventory)]) == 0
    original = json.loads(capsys.readouterr().out)
    store = SessionStore(load_config(config, allow_missing=True).sessions_path)
    assert store.reviewed_evidence("127.0.0.2") is None

    def forbidden(*args):
        raise AssertionError("The evidence store was read before authorization")

    proposal = propose("127.0.0.1", Mode.FULL, port=102)
    assert proposal.summary["tcp_ports"] == [102]
    denied = assess_target(proposal.request, output_dir=tmp_path, reviewed_evidence=forbidden)
    assert not denied.authorized
    wider_scope = replace(proposal.authorize(True), ports=(102, 502))
    denied = assess_target(wider_scope, output_dir=tmp_path, reviewed_evidence=forbidden)
    assert not denied.authorized
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        listener.settimeout(1)
        port = listener.getsockname()[1]
        assert main(args + ["--tcp-port", str(port), "--approve"]) == 0
        current = json.loads(capsys.readouterr().out)
        with listener.accept()[0] as peer:
            peer.settimeout(1)
            assert peer.recv(1) == b""
        assert main(args + ["--mode", "quick", "--tcp-port", str(port), "--approve"]) == 0
        quick = json.loads(capsys.readouterr().out)

    state = current["assessment_state"]
    assert state["coverage"]["current_tcp"] == [{"port": port, "state": "open"}]
    assert state["coverage"]["saved_evidence"]["session"] == original["run_id"]
    assert state["coverage"]["inventory_totals"] == {"industrial": 1, "non_industrial": 1, "unidentified": 1}
    assert state["coverage"]["historical_protocols"] == []
    assert state["completed_checks"] == ["firmware_advisories"]
    record, = current["identification"]["operational"]["cve_records"]
    assert record["comparison_origin"] == "saved_record" and record["disposition"] == "potentially_applicable"
    assert "as-built product and firmware" in explain(state, Question.NEXT_STEPS)
    assert "SSH on 22/tcp" in explain(state, Question.NEXT_STEPS)
    assert quick["assessment_state"]["coverage"]["saved_evidence"] is None
    assert store.reviewed_evidence("127.0.0.1")[0]["reused_from"]["session"] == original["run_id"]
    old_identification, old_industrial = reviewed_projection(
        original, original["run_id"], now.isoformat(), now=now + timedelta(days=31)
    )
    assert not old_identification["operational"]["cve_records"]
    assert old_identification["operational"]["stored_advisories"][0]["identifier"] == record["identifier"]
    assert old_industrial["fields"]["firmware"]["quality"] == "historical"


def test_saved_inventory_and_identity_retain_separate_session_provenance(tmp_path, capsys):
    config = tmp_path / "config.json"
    args = ["--config", str(config), "127.0.0.1", "--format", "json", "--offline", "--evidence"]
    trace = tmp_path / "tshark.json"
    trace.write_text(json.dumps([{"_source": {"layers": {
        "frame.protocols": ["ip:udp:dns"], "ip.src": ["127.0.0.2"], "ip.dst": ["127.0.0.1"],
        "udp.srcport": ["43210"], "udp.dstport": ["53"],
    }}}]))
    assert main(args + [str(trace)]) == 0
    inventory_run = json.loads(capsys.readouterr().out)
    evidence = tmp_path / "engineering.json"
    evidence.write_text(json.dumps({
        "schema_version": 1, "target": "127.0.0.1",
        "records": [{"fields": {"manufacturer": "Example Controls"}, "reference": "controlled-review-fixture",
                     "source": "imported", "observed_at": datetime.now(UTC).isoformat()}],
    }))
    assert main(args + [str(evidence)]) == 0
    identity_run = json.loads(capsys.readouterr().out)
    store = SessionStore(load_config(config, allow_missing=True).sessions_path)
    identification, industrial = store.reviewed_evidence("127.0.0.1")
    assert identification["reused_from"]["session"] == identity_run["run_id"]
    assert identification["inventory_reused_from"]["session"] == inventory_run["run_id"]
    assert identification["inventory"]["protocols"][0]["application"] == "dns"
    assert industrial["fields"]["manufacturer"]["value"] == "Example Controls"
