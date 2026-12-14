"""Recorded tool interoperability, scope, provenance and operator workflow checks."""
import asyncio
from hashlib import sha256
from ipaddress import ip_address
import json
from pathlib import Path
import socket

import pytest

from src.adaptive_state import Question
from src.copilot import Copilot
from src.inventory_import import load_inventory
from src.operator_cli import main
from src.operator_config import load_config
from src.report_exports import export_report
from src.report_view import evidence_sections
from src.sessions import SessionStore, session_state

FIXTURES = Path(__file__).resolve().parents[1] / "data/inventory_fixtures"
TARGET = ip_address("127.0.0.1")
INPUTS = tuple(f"{name}={FIXTURES / path}" for name, path in (
    ("nmap", "nmap.xml"), ("tshark", "tshark.json"), ("zeek", "zeek.json"), ("suricata", "suricata.json"),
))


def test_recorded_producers_match_ground_truth_and_keep_sources():
    data = load_inventory(INPUTS + INPUTS, TARGET)
    assert len(data["sources"]) == 4
    for source, spec in zip(data["sources"], INPUTS, strict=True):
        fmt, filename = spec.split("=", 1)
        assert source["format"] == fmt and source["matched_target"]
        assert source["sha256"] == sha256(Path(filename).read_bytes()).hexdigest()
    assert {row["application"]: row["formats"] for row in data["protocols"]} == {
        "s7comm": ["tshark"], "modbus_tcp": ["suricata", "tshark", "zeek"],
        "mqtt": ["suricata", "tshark", "zeek"], "http": ["suricata", "tshark", "zeek"],
    }
    assert {row["port"] for row in data["endpoints"] if row["application"]} == {102, 502, 1883, 18080}
    assert {row["port"] for row in data["endpoints"] if row["state"] == "open"} == {42229}
    for ref in ("inventory/3", "inventory/4"):
        assert any(row["port"] == 502 and row["basis"] == "transport_metadata" and ref in row["references"]
                   for row in data["endpoints"])
    sanitized = json.dumps(data)
    for private in ("192.0.2.77", "127.0.0.2", str(FIXTURES), "synthetic.invalid", "packet_sourceport"):
        assert private not in sanitized


def test_tshark_ek_matches_selected_json_fields():
    json_data = load_inventory((INPUTS[1],), TARGET)
    ek_data = load_inventory((f"tshark={FIXTURES / 'tshark-ek.json'}",), TARGET)
    assert ek_data["endpoints"] == json_data["endpoints"]
    assert ek_data["protocols"] == json_data["protocols"]


def test_nmap_table_hint_is_never_decoder_evidence(tmp_path):
    path = tmp_path / "hint.xml"
    path.write_text('''<nmaprun><host><address addr="2001:0db8:0::1" addrtype="ipv6"/>
      <ports><port protocol="tcp" portid="102"><state state="open"/>
      <service name="s7comm" method="table" product="Operator private data"/></port></ports></host></nmaprun>''')
    data = load_inventory((f"nmap={path}",), ip_address("2001:db8::1"))
    assert data["endpoints"][0]["basis"] == "port_table_hint"
    assert not data["protocols"]
    assert "private data" not in repr(data)


def test_tshark_ignores_malformed_and_ambiguous_decoding(tmp_path):
    path = tmp_path / "trace.json"
    clear = {"frame.protocols": ["ip:tcp:modbus"], "ip.src": ["127.0.0.2"], "ip.dst": [str(TARGET)],
             "tcp.srcport": ["43210"], "tcp.dstport": ["502"]}
    path.write_text(json.dumps([{"_source": {"layers": clear | edits}} for edits in (
        {"_ws.malformed": ["1"]}, {"frame.protocols": ["ip:ip:tcp:modbus"]},
        {"ip.src": ["127.0.0.2", "127.0.0.3"]},
    )]))
    data = load_inventory((f"tshark={path}",), TARGET)
    assert not data["protocols"]
    assert data["endpoints"][0]["references"] == {"inventory/1": 1}


def test_scope_and_xml_limits(tmp_path):
    with pytest.raises(ValueError, match="authorized target"):
        load_inventory(INPUTS, ip_address("192.0.2.200"))
    path = tmp_path / "bad.xml"
    path.write_text('<!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///etc/hostname">]><nmaprun/>')
    with pytest.raises(ValueError, match="declaration"):
        load_inventory((f"nmap={path}",), TARGET)
    alias = tmp_path / "link.xml"
    alias.symlink_to(FIXTURES / "nmap.xml")
    with pytest.raises(OSError):
        load_inventory((f"nmap={alias}",), TARGET)


def test_ip_first_workflow_persists_inventory_and_cites_report(tmp_path, monkeypatch, capsys):
    def forbidden(*args, **kwargs):
        pytest.fail("Offline evidence attempted network I/O")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    config_path = tmp_path / "config.json"
    argv = ["--config", str(config_path), "assess", str(TARGET), "--offline", "--format", "json"]
    for spec in INPUTS:
        argv.extend(("--inventory", spec))
    assert main(argv) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["observations"] == [] and result["device"] is None
    assert result["identification"]["inventory"]["sources"][3]["matched_target"]
    config = load_config(config_path, allow_missing=True)
    state = session_state(SessionStore(config.sessions_path).get(result["run_id"]))
    assert state["identification"] == result["identification"]
    answer = Copilot().ask(state, Question.PROTOCOL)
    assert "s7comm (tshark)" in answer.explanation
    assert "modbus_tcp (suricata, tshark, zeek)" in answer.explanation
    assert answer.evidence_ids
    report = json.loads(Path(result["report_path"]).read_text())
    for reference in answer.evidence_ids:
        assert any(section.title.startswith(f"Evidence {reference} · ") for section in evidence_sections(report))
    assert report["scope"]["requested_ports"] == []
    assert not report["confirmed_findings"]
    html = export_report(report, "html")[1]
    csv = export_report(report, "csv")[1]
    assert b"Imported network inventory" in html and b"Inventory source provenance" in html
    assert b"inventory_endpoint" in csv and b"inventory_source" in csv
    assert str(FIXTURES).encode() not in html


def test_terminal_review_accepts_more_than_one_inventory_export(tmp_path):
    pytest.importorskip("textual")
    from src.tui import OperatorApp

    async def scenario():
        app = OperatorApp(tmp_path / "config.json")
        async with app.run_test(size=(110, 30)) as pilot:
            await pilot.press("home", "down", "enter")
            app.query_one("#target-ip").value = str(TARGET)
            app.query_one("#industrial-offline").value = True
            app.query_one("#inventory-sources").load_text("\n".join(INPUTS))
            await pilot.pause()
            app.review_scope()
            assert app.reviewed and not app.reviewed[1].request.live
            app.start_assessment()
            for _ in range(50):
                if app.last_result is not None:
                    break
                await pilot.pause(.05)
            assert app.last_result is not None and app.last_result.run.status == "succeeded"
            assert len(app.last_result.identification["inventory"]["sources"]) == 4

    asyncio.run(scenario())


def test_advisory_requires_matching_model_and_compatible_identity_provenance(tmp_path):
    from src.industrial import Evidence, Field, Source, advisory_candidates, summarize

    stamp = "2026-01-01T00:00:00Z"
    path = tmp_path / "catalog.json"
    baseline = {"id": "LAB-A", "manufacturer": "Northstar Automation", "product_family": "Vector UA",
                "from": "2.7.0", "before": "2.8.0", "source": "https://www.se.com/",
                "published_at": stamp, "severity": "medium", "remediation": "Review lab settings.",
                "selectors": {"hardware_model": "Vector UA 7"}}
    path.write_text(json.dumps([baseline, baseline | {
        "id": "LAB-B", "manufacturer": "Rivermill Instruments", "product_family": "Bench Modbus",
        "source": "https://www.rockwellautomation.com/", "selectors": {"hardware_revision": "H2"},
    }]))
    for vendor, product, field, model, expected_id in (
        ("Northstar Automation", "Vector UA", Field.HARDWARE, "Vector UA 7", "LAB-A"),
        ("Rivermill Instruments", "Bench Modbus", Field.REVISION, "H2", "LAB-B"),
    ):
        identity = {Field.MANUFACTURER: vendor, Field.PRODUCT_FAMILY: product}
        version = {Field.FIRMWARE: "2.7.1"}
        for values, source, expected in (
            ({field: model} | version, Source.IMPORTED, "potentially_applicable"),
            (version, Source.IMPORTED, "unverified_identity"),
            ({field: model} | version, Source.SIMULATED, "unverified_version"),
            ({field: model} | version | {Field.FIRMWARE: "2.8.0"}, Source.IMPORTED, None),
            ({field: "different"} | version, Source.IMPORTED, None),
        ):
            rows = (Evidence(identity, Source.IMPORTED, "inventory", stamp),
                    Evidence(values, source, "diagnostic", stamp))
            candidates = advisory_candidates(path, summarize(rows))
            if expected is None:
                assert not candidates
            else:
                candidate, = candidates
                assert (candidate.identifier, candidate.applicability) == (expected_id, expected)
                assert field in candidate.identity_fields


def test_imported_inventory_does_not_authorize_live_connectivity(tmp_path, monkeypatch, capsys):
    def forbidden(*args, **kwargs):
        pytest.fail("Unauthorized run accessed scoped data or target I/O")

    monkeypatch.setattr("src.target_assessment.load_inventory", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    assert main(["--config", str(tmp_path / "config.json"), "assess", str(TARGET),
                 "--inventory", INPUTS[0], "--format", "json"]) == 3
    assert "explicitly approve" in json.loads(capsys.readouterr().out)["reason"]


def test_synthetic_source_cannot_be_double_counted_as_an_import():
    synthetic = "synthetic:" + INPUTS[0]
    assert load_inventory((synthetic,), TARGET)["sources"][0]["origin"] == "simulated"
    with pytest.raises(ValueError, match="Conflicting origin"):
        load_inventory((synthetic, INPUTS[0]), TARGET)


def test_wireshark_nested_packet_json_keeps_only_selected_metadata():
    data = load_inventory((f"tshark={FIXTURES / 'wireshark.json'}",), TARGET)
    assert {row["application"] for row in data["protocols"]} == {"http", "s7comm", "mqtt", "modbus_tcp"}
    assert "synthetic.invalid" not in repr(data)
    assert "Vendor" not in repr(data)
