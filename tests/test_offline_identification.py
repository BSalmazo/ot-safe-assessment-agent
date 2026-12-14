import json
from ipaddress import ip_address
from pathlib import Path
import socket
from struct import pack

import pytest

from src.capture_analysis import ServiceConfidence, analyze_capture
from src.contracts import Asset
from src.diagnostic_export import load_diagnostic_export
from src.operator_cli import main
from src.siemens_identity import IdentityField

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data/identification_fixtures"
TARGET = ip_address("192.0.2.10")
ASSET = Asset("sample-s7-1200", TARGET)


def test_pcap_reports_only_target_metadata_and_distinguishes_evidence():
    result = analyze_capture(DATA / "synthetic.pcap", TARGET, synthetic=True)
    assert result.packets_read == 4 and result.scoped_packets == 3
    assert result.origin == "simulated"
    assert result.flows[0].service == "tpkt_cotp_connection_confirm"
    assert result.flows[0].confidence is ServiceConfidence.OBSERVED
    assert result.flows[0].direction == "outbound"
    assert result.flows[1].confidence is ServiceConfidence.HYPOTHESIS
    assert result.flows[2].transport == "udp" and result.flows[2].service is None
    assert result.unknown_identity == ("manufacturer", "model", "firmware")
    assert result.flows[0].first_seen.endswith("+00:00")
    assert str(TARGET) not in repr(result)
    assert "SYNTHETIC_IGNORED_BYTES" not in repr(result)


@pytest.mark.parametrize("data", [
    b"broken",
    (DATA / "synthetic.pcap").read_bytes()[:-1],
    pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101) + pack("<IIII", 0, 1_000_000, 0, 0),
    pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101) + pack("<IIII", 0, 0, 0, 0) * 4097,
])
def test_bad_records_are_rejected(tmp_path, data):
    path = tmp_path / "capture.pcap"
    path.write_bytes(data)
    with pytest.raises(ValueError):
        analyze_capture(path, TARGET)


def test_capture_size_limit_and_symlink(tmp_path):
    path = tmp_path / "oversize.pcap"
    with path.open("wb") as stream:
        stream.truncate(8 * 1024 * 1024 + 1)
    with pytest.raises(ValueError, match="bounded"):
        analyze_capture(path, TARGET)
    alias = tmp_path / "alias.pcap"
    alias.symlink_to(DATA / "synthetic.pcap")
    with pytest.raises(OSError):
        analyze_capture(alias, TARGET)


def test_nodeset_uses_standard_di_namespace_and_keeps_firmware_unknown():
    rows = load_diagnostic_export(DATA / "diagnostic-manifest.json", ASSET)
    assert {row.field for row in rows} == {
        IdentityField.MANUFACTURER, IdentityField.PRODUCT_MODEL, IdentityField.SOFTWARE,
    }
    assert {row.confidence for row in rows} == {"simulated"}
    assert all(row.observed_at == "2026-01-15T10:00:00+00:00" for row in rows)


@pytest.mark.parametrize("patch", [
    {"target": "192.0.2.11"},
    {"nodeset": "../device.nodeset2.xml"},
    {"origin": "live"},
    {"object_node": "ns=2;s=OtherDevice"},
])
def test_diagnostic_manifest_enforces_binding_and_source(tmp_path, patch):
    xml = DATA / "device.nodeset2.xml"
    (tmp_path / xml.name).write_bytes(xml.read_bytes())
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(json.loads((DATA / "diagnostic-manifest.json").read_text()) | patch))
    with pytest.raises(ValueError):
        load_diagnostic_export(path, ASSET)


def test_nodeset_rejects_doctype(tmp_path):
    xml = DATA / "device.nodeset2.xml"
    (tmp_path / xml.name).write_text('<!DOCTYPE UANodeSet [<!ENTITY x SYSTEM "file:///etc/hostname">]><UANodeSet/>')
    path = tmp_path / "manifest.json"
    path.write_bytes((DATA / "diagnostic-manifest.json").read_bytes())
    with pytest.raises(ValueError, match="unsupported XML"):
        load_diagnostic_export(path, ASSET)


def test_cli_combines_offline_evidence_without_network(tmp_path, capsys, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("offline assessment attempted network I/O")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    assert main([
        "assess", str(TARGET), "--asset-id", ASSET.asset_id,
        "--policy", str(ROOT / "config/policy_target_fixture.yaml"), "--port", "102", "--mode", "full",
        "--fixture", str(ROOT / "data/target_fixtures/s7-1200.json"),
        "--pcap", str(DATA / "synthetic.pcap"), "--pcap-synthetic",
        "--diagnostic-export", str(DATA / "diagnostic-manifest.json"), "--output-dir", str(tmp_path),
    ]) == 0
    captured = capsys.readouterr().out
    assert "Offline PCAP (simulated)" in captured
    assert "tpkt_cotp_connection_confirm (observed)" in captured
    assert "Independently validated service identity: unavailable" in captured
    report_text = next(tmp_path.glob("target_assessment_*.json")).read_text()
    assert "SYNTHETIC_IGNORED" not in report_text
    report = json.loads(report_text)
    assert report["identification"]["remote_identity"] == "unsupported"
    assert report["siemens"]["fields"]["software_version"]["value"] == "5.1.0"
    assert report["siemens"]["fields"]["firmware_version"]["value"] == "4.4"
    assert report["assessment_state"]["identification"] == report["identification"]


def test_pcap_cannot_be_submitted_with_live_mode(tmp_path, capsys):
    assert main([
        "assess", "127.0.0.1", "--asset-id", "loopback-fixture", "--profile", "network_discovery",
        "--policy", str(ROOT / "config/policy_target_loopback.yaml"), "--port", "18080",
        "--live", "--approve", "--pcap", str(DATA / "synthetic.pcap"), "--output-dir", str(tmp_path),
    ]) == 3
    assert "invalid_target_request" in capsys.readouterr().err
    assert not list(tmp_path.iterdir())


def test_big_endian_nanosecond_raw_ipv6(tmp_path):
    source, destination = ip_address("2001:db8::1"), ip_address("2001:db8::2")
    udp = pack("!HHHH", 4840, 33123, 8, 0)
    frame = pack("!IHBB", 6 << 28, len(udp), 17, 64) + source.packed + destination.packed + udp
    path = tmp_path / "ipv6.pcap"
    path.write_bytes(
        pack(">IHHIIII", 0xa1b23c4d, 2, 4, 0, 0, 65535, 101)
        + pack(">IIII", 1768471200, 123456789, len(frame), len(frame)) + frame
    )
    result = analyze_capture(path, source)
    assert result.link_type == "raw_ip"
    assert result.scoped_packets == 1
    assert result.flows[0].first_seen.endswith(".123456+00:00")
    assert result.flows[0].transport == "udp"


def test_scope_is_checked_before_offline_file_parsing(tmp_path, monkeypatch, capsys):
    def forbidden(*args, **kwargs):
        pytest.fail("unscoped file parsing attempted")

    monkeypatch.setattr("src.target_assessment.analyze_capture", forbidden)
    assert main([
        "assess", "192.0.2.10", "--asset-id", "unregistered",
        "--policy", str(ROOT / "config/policy_target_fixture.yaml"), "--port", "102",
        "--pcap", str(DATA / "synthetic.pcap"), "--output-dir", str(tmp_path),
    ]) == 3
    assert "out_of_scope" in capsys.readouterr().err


def test_truncated_ip_datagram_cannot_promote_port_hint(tmp_path):
    raw = bytearray((DATA / "synthetic.pcap").read_bytes())
    # Advertise more IPv4 bytes than were captured, without changing record framing.
    offset = 24 + 16 + 14 + 2
    raw[offset:offset + 2] = pack("!H", 1200)
    path = tmp_path / "truncated-ip.pcap"
    path.write_bytes(raw)
    result = analyze_capture(path, TARGET)
    assert result.flows[0].service == "iso_on_tcp_or_s7"
    assert result.flows[0].confidence is ServiceConfidence.HYPOTHESIS


def _modbus_trace(tmp_path, *, transaction=7, reply_unit=1, stale=False, malformed=False):
    peer = ip_address("192.0.2.11")

    def frame(src, dst, sport, dport, body):
        tcp = pack("!HHIIBBHHH", sport, dport, 1, 0, 0x50, 0x18, 4096, 0, 0) + body
        return pack("!BBHHHBBH", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0) + src.packed + dst.packed + tcp

    def mbap(identifier, unit, payload):
        return pack("!HHHB", identifier, 0, len(payload) + 1, unit) + payload

    request = mbap(7, 1, bytes.fromhex("2b0e0100"))
    objects = b"\x00\x06Vendor\x01\x05Model\x02\x031.0"
    response = mbap(transaction, reply_unit, bytes.fromhex("2b0e0101000003") + objects)
    records = [
        frame(peer, TARGET, 43000, 15502, request),
        frame(TARGET, peer, 15502, 43000, response[:-1] if malformed else response),
    ]
    path = tmp_path / "device-id.pcap"
    path.write_bytes(pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101) + b"".join(
        pack("<IIII", 1_767_000_000 + i * (6 if stale else 1), 0, len(record), len(record)) + record
        for i, record in enumerate(records)
    ))
    return path


def test_modbus_capture_matches_request_and_does_not_export_device_payload(tmp_path):
    result = analyze_capture(_modbus_trace(tmp_path), TARGET, synthetic=True)
    observed = result.flows[1]
    assert observed.target_port == 15502
    assert observed.confidence is ServiceConfidence.OBSERVED
    assert observed.structural_observations == ("modbus_tcp_device_identification",)
    assert "Vendor" not in repr(result) and "Model" not in repr(result)


@pytest.mark.parametrize("options", [{"transaction": 8}, {"reply_unit": 2}, {"stale": True}, {"malformed": True}])
def test_modbus_capture_ignores_unmatched_or_incomplete_responses(tmp_path, options):
    result = analyze_capture(_modbus_trace(tmp_path, **options), TARGET)
    assert all(row.confidence is not ServiceConfidence.OBSERVED for row in result.flows)


def _split_capture(tmp_path, segments):
    target, peer = TARGET, ip_address("192.0.2.11")
    records = []
    for outbound, sequence, payload in segments:
        source, destination = (target, peer) if outbound else (peer, target)
        sport, dport = (6550, 41400) if outbound else (41400, 6550)
        tcp = pack("!HHIIBBHHH", sport, dport, sequence, 0, 0x50, 0x18, 4096, 0, 0) + payload
        packet = pack("!BBHHHBBH", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0) + source.packed + destination.packed + tcp
        records.append(pack("<IIII", 1_767_000_000, len(records), len(packet), len(packet)) + packet)
    path = tmp_path / "bounded-stream.pcap"
    path.write_bytes(pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101) + b"".join(records))
    return analyze_capture(path, target)


def test_reordered_opc_ua_diagnostic_frames_are_matched_without_retaining_url(tmp_path):
    url = b"opc.tcp://synthetic.invalid/diagnostics"
    header = pack("<IIIII", 0, 65536, 65536, 0, 0)
    hello = b"HELF" + pack("<I", 32 + len(url)) + header + pack("<I", len(url)) + url
    ack = b"ACKF" + pack("<I", 28) + header
    result = _split_capture(tmp_path, [
        (False, 110, hello[10:]), (False, 100, hello[:10]),
        (True, 210, ack[10:]), (True, 200, ack[:10]),
    ])
    assert result.flows[1].service == "opc_ua_tcp_hello_ack"
    assert result.flows[1].confidence is ServiceConfidence.OBSERVED
    assert "synthetic.invalid" not in repr(result)


def test_inconsistent_overlap_rejects_reassembled_frame(tmp_path):
    hello = bytes.fromhex("101000044d51545404020005000474657374")
    ack = bytes.fromhex("20020000")
    result = _split_capture(tmp_path, [(False, 100, hello[:10]), (False, 108, b"wrong" + hello[13:]),
                                      (True, 200, ack)])
    assert all(row.confidence is not ServiceConfidence.OBSERVED for row in result.flows)


def test_mqtt_clean_handshake_is_not_a_port_hint(tmp_path):
    hello = bytes.fromhex("101000044d51545404020005000474657374")
    result = _split_capture(tmp_path, [(False, 100, hello), (True, 200, bytes.fromhex("20020000"))])
    assert result.flows[1].service == "mqtt311_connect_connack"


def test_nodeset_merges_supported_opc_ua_identity_fields_into_generic_inventory(tmp_path):
    import xml.etree.ElementTree as ET

    from src.diagnostic_export import UA, TYPES
    from src.industrial import Field, from_diagnostics, summarize
    from src.adaptive_state import snapshot, with_evidence

    document = ET.parse(DATA / "device.nodeset2.xml")
    variable = document.getroot().find(f"{UA}UAVariable[@BrowseName='1:SoftwareRevision']")
    assert variable is not None
    namespace = variable.attrib["BrowseName"].split(":")[0]
    for name, value in (("HardwareRevision", "H2"), ("ProductCode", "LAB-UA-007")):
        node = ET.fromstring(ET.tostring(variable))
        node.set("NodeId", f"ns={namespace};s={name}")
        node.set("BrowseName", f"{namespace}:{name}")
        node.find(f"{UA}Value/{TYPES}String").text = value
        document.getroot().append(node)
    document.write(tmp_path / "device.nodeset2.xml")
    manifest = tmp_path / "manifest.json"
    manifest.write_bytes((DATA / "diagnostic-manifest.json").read_bytes())
    rows = load_diagnostic_export(manifest, ASSET)
    fields = summarize(from_diagnostics(rows))
    expected = {Field.MANUFACTURER, Field.HARDWARE, Field.SOFTWARE, Field.REVISION, Field.PRODUCT_CODE}
    assert {field for field, info in fields.items() if info["value"] is not None} == expected
    assert {fields[field]["observations"][0]["source"] for field in expected} == {"simulated"}
    assert fields[Field.FIRMWARE]["status"] == "unknown"
    state = with_evidence(snapshot(), industrial={"fields": fields})
    assert "manufacturer" not in state["missing_information"]
    assert "firmware_version" in state["missing_information"]
