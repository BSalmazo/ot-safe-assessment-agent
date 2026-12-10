#!/usr/bin/env python3
"""Verify the installed CLI against real isolated listeners and independently recorded evidence."""
from contextlib import ExitStack
from datetime import UTC, datetime
from http.client import HTTPConnection
from http.server import HTTPServer
from ipaddress import ip_address
import json
from pathlib import Path
import socket
from socketserver import TCPServer
from struct import pack
from subprocess import check_output
import sys
from tempfile import TemporaryDirectory
from threading import Thread

from src.industrial_lab import _Handler, _ModbusIdentityLab, _frame, _read_frame
from src.modbus_evidence import basic_response

TARGET = "127.0.0.73"
PEER = "127.0.0.1"
PUBLIC_ID = "CVE-2099-11111"


def recorded_exchange(source_port, port, request, response, stamp):
    """Reconstruct two PCAP frames from the recorded synthetic application bytes."""
    header = pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101)
    frames = []
    for left, right, sport, dport, body in (
        (PEER, TARGET, source_port, port, request),
        (TARGET, PEER, port, source_port, response),
    ):
        segment = pack("!HHIIBBHHH", sport, dport, 1, 0, 0x50, 0x18, 4096, 0, 0) + body
        ip = pack("!BBHHHBBH", 0x45, 0, 20 + len(segment), 1, 0, 64, 6, 0)
        frame = ip + ip_address(left).packed + ip_address(right).packed + segment
        frames.append(pack("<IIII", int(stamp.timestamp()), len(frames), len(frame), len(frame)) + frame)
    return header + b"".join(frames)


def run(entry):
    with TemporaryDirectory() as working, ExitStack() as stack:
        root = Path(working)
        inbox = root / "evidence" / TARGET
        http = stack.enter_context(HTTPServer((TARGET, 0), _Handler))
        modbus = stack.enter_context(TCPServer((TARGET, 0), _ModbusIdentityLab))
        unknown = stack.enter_context(socket.socket())
        datagram = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        unknown.bind((TARGET, 0))
        unknown.listen()
        datagram.bind((TARGET, 0))
        for server in (http, modbus):
            worker = Thread(target=server.serve_forever, kwargs={"poll_interval": .025}, daemon=True)
            worker.start()
            stack.callback(server.shutdown)
        modbus_port, http_port = modbus.server_address[1], http.server_address[1]
        expected = {("tcp", modbus_port): "industrial", ("tcp", http_port): "non_industrial",
                    ("tcp", unknown.getsockname()[1]): "unidentified", ("udp", datagram.getsockname()[1]): "unidentified"}

        def cli(*args):
            return check_output([entry, "--config", str(root / "config.json"), *args], cwd=root, text=True, timeout=30)

        preview = json.loads(cli(TARGET, "--review", "--format", "json"))
        assert preview["tcp_ports"] == []
        assert not (root / "sessions.sqlite3").exists()
        empty = json.loads(cli(TARGET, "--approve", "--format", "json"))
        assert {(row["transport"], row["port"]) for row in empty["assessment_state"]["coverage"]["services"]} == expected.keys()
        assert empty.get("industrial") is None

        stamp = datetime.now(UTC)
        query = _frame(1, 1, bytes.fromhex("2b0e0100"))
        with socket.create_connection((TARGET, modbus_port), timeout=1, source_address=(PEER, 0)) as client:
            peer_port = client.getsockname()[1]
            client.sendall(query)
            with client.makefile("rb") as stream:
                reply = _read_frame(stream)
        values = dict(basic_response(reply).objects)
        assert values[2] == "1.0"
        client = HTTPConnection(TARGET, http_port, timeout=1, source_address=(PEER, 0))
        try:
            client.connect()
            http_peer = client.sock.getsockname()[1]
            client.request("GET", "/health")
            message = client.getresponse()
            assert message.version == 10 and message.status == 200
            message.read()
        finally:
            client.close()

        inbox.mkdir(parents=True)
        (inbox / "modbus.pcap").write_bytes(recorded_exchange(peer_port, modbus_port, query, reply, stamp))
        (inbox / "http.log").write_text(json.dumps({
            "id.orig_h": PEER, "id.orig_p": http_peer, "id.resp_h": TARGET, "id.resp_p": http_port,
            "proto": "tcp", "service": "http", "ts": stamp.timestamp(),
        }) + "\n")
        # Firmware is a documentary controller record. Modbus object 2 is device revision.
        identity = {"hardware_model": values[1], "manufacturer": values[0], "firmware": "2.7.1"}
        (inbox / "engineering.json").write_text(json.dumps({"schema_version": 1, "target": TARGET, "records": [
            {"fields": identity, "reference": "controlled-lab-fixture", "source": "imported", "observed_at": stamp.isoformat()}
        ]}))
        (inbox / "public-cve-fixture.json").write_text(json.dumps({
            "dataType": "CVE_RECORD", "dataVersion": "5.1",
            "cveMetadata": {"cveId": PUBLIC_ID, "state": "PUBLISHED"},
            "containers": {"cna": {"affected": [{"vendor": identity["manufacturer"], "product": identity["hardware_model"],
                                                 "versions": [{"version": "2.7.1", "status": "affected"}]}]}},
        }))
        result = json.loads(cli(TARGET, "--approve", "--format", "json"))
        coverage = result["assessment_state"]["coverage"]
        rows = {(row["transport"], row["port"]): row for row in coverage["services"]}
        actual = {key: row["classification"] for key, row in rows.items()}
        assert actual == expected
        assert coverage["managed_inventory"] == {"inbox": "processed", "local_listeners": "observed"}
        assert result["observations"] == []
        assert rows["tcp", modbus_port]["candidates"][0]["basis"] == "recorded_exchange"
        assert rows["tcp", http_port]["candidates"][0]["basis"] == "decoder_observation"
        assert not rows["tcp", unknown.getsockname()[1]]["candidates"]
        assert rows["tcp", modbus_port]["modules"][0]["name"] == "modbus_device_identification"
        assert all(result["industrial"]["fields"][field]["value"] == value for field, value in identity.items())
        assert result["identification"]["operational"]["cve_records"][0]["disposition"] == "potentially_applicable"
        assert "modbus device identification" in cli("chat", result["run_id"], "--topic", "next_steps")
        report = cli("reports", "--show", Path(result["report_path"]).name, "--export", "html")
        assert "Reconciled service inventory" in report and "No target traffic was sent." in report
        assert PUBLIC_ID in report and "Potentially applicable".lower() in report.lower()
        print(json.dumps({"expected_endpoints": len(expected), "observed_endpoints": len(rows),
                          "correct_classifications": sum(actual[key] == expected[key] for key in expected),
                          "unidentified_preserved": sum(value == "unidentified" for value in actual.values()),
                          "assessment_target_connections": len(result["observations"]),
                          "modbus_exchange": "verified", "engineering_identity": "matched",
                          "advisory_fixture": "potentially_applicable", "copilot_and_html": "verified"}, indent=2))


if __name__ == "__main__":
    run(str(Path(sys.argv[1]).absolute()) if len(sys.argv) > 1 else "otsafe")
