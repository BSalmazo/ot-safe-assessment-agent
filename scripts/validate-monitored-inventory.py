#!/usr/bin/env python3
"""Compare installed passive inventory against independently configured loopback services."""
from contextlib import ExitStack
from http.client import HTTPConnection
from http.server import HTTPServer
from ipaddress import ip_address
import json
from pathlib import Path
from selectors import DefaultSelector, EVENT_READ
import socket
from socketserver import BaseRequestHandler, TCPServer, UDPServer
from struct import pack
from subprocess import Popen, PIPE, check_output
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import time_ns

from src.industrial_lab import _Handler, _ModbusIdentityLab, _frame, _read_frame
from src.modbus_evidence import basic_response

TARGET, PEER = "127.0.0.73", "127.0.0.1"


class OpaqueTCP(BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"opaque tcp")


class OpaqueUDP(BaseRequestHandler):
    def handle(self):
        _, listener = self.request
        listener.sendto(b"opaque udp", self.client_address)


def record_packets(listener, stop, frames):
    address = ip_address(TARGET).packed
    while not stop.is_set():
        try:
            packet, origin = listener.recvfrom(65535)
        except TimeoutError:
            continue
        if (origin[2] == socket.PACKET_OUTGOING or len(packet) < 20 or packet[0] >> 4 != 4
                or address not in (packet[12:16], packet[16:20]) or packet[9] not in frames):
            continue
        seconds, fraction = divmod(time_ns(), 1_000_000_000)
        frames[packet[9]].append(pack("<IIII", seconds, fraction // 1000, len(packet), len(packet)) + packet)


def run(entry, *, managed=False, method="full"):
    with TemporaryDirectory() as working, ExitStack() as stack:
        root = Path(working)
        inbox = root / "monitoring" / TARGET
        if not managed:
            inbox.mkdir(parents=True)
        http_servers = [stack.enter_context(HTTPServer((TARGET, 0), _Handler)) for _ in range(2)]
        tcp_modbus = stack.enter_context(TCPServer((TARGET, 0), _ModbusIdentityLab))
        tcp_opaque = [stack.enter_context(TCPServer((TARGET, 0), OpaqueTCP)) for _ in range(2)]
        udp_opaque = [stack.enter_context(UDPServer((TARGET, 0), OpaqueUDP)) for _ in range(2)]
        silent = stack.enter_context(socket.socket())
        silent.bind((TARGET, 0))
        silent.listen()
        for server in (*http_servers, tcp_modbus, *tcp_opaque, *udp_opaque):
            Thread(target=server.serve_forever, kwargs={"poll_interval": .025}, daemon=True).start()
            stack.callback(server.shutdown)

        http_ports, unknown_tcp_ports, unknown_udp_ports = (
            [server.server_address[1] for server in servers] for servers in (http_servers, tcp_opaque, udp_opaque)
        )
        mp = tcp_modbus.server_address[1]
        expected = {
            ("tcp", mp): "industrial",
            **{("tcp", port): "non_industrial" for port in http_ports},
            **{("tcp", port): "unidentified" for port in unknown_tcp_ports},
            **{("udp", port): "unidentified" for port in unknown_udp_ports},
        }
        if not managed:
            recorder = stack.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800)))
            recorder.bind(("lo", 0x0800))
            recorder.settimeout(.1)
            stop = Event()
            frames = {6: [], 17: []}
            worker = Thread(target=record_packets, args=(recorder, stop, frames), daemon=True)
            worker.start()
            stack.callback(worker.join, 1)
            stack.callback(stop.set)

        base = [entry, "--config", str(root / "config.json")]
        target = [TARGET, "--mode", method]
        scope = json.loads(check_output([*base, *target, "--review", "--format", "json"], cwd=root, timeout=10))
        assert scope["tcp_ports"] == []
        assert not (root / "sessions.sqlite3").exists()
        if managed:
            assert scope["monitor_interface"] == "lo" and not list(root.iterdir())
        else:
            assert not list(inbox.iterdir())
        with Popen([*base, *target, "--approve", "--events", "--format", "json"], cwd=root,
                   stdout=PIPE, stderr=PIPE, bufsize=0) as process, DefaultSelector() as selector:
            try:
                selector.register(process.stderr, EVENT_READ)
                while selector.select(10):
                    line = process.stderr.readline()
                    if not line:
                        raise AssertionError("Assessment exited before authorizing its scope.")
                    if json.loads(line).get("stage") == ("monitor_ready" if managed else "authorized"):
                        break
                else:
                    raise TimeoutError("Assessment did not authorize its scope.")

                for port in http_ports:
                    client = HTTPConnection(TARGET, port, timeout=1, source_address=(PEER, 0))
                    try:
                        client.request("GET", "/health")
                        response = client.getresponse()
                        assert response.status == 200 and response.read()
                    finally:
                        client.close()
                with socket.create_connection((TARGET, mp), timeout=1, source_address=(PEER, 0)) as client:
                    client.sendall(_frame(1, 1, bytes.fromhex("2b0e0100")))
                    with client.makefile("rb") as stream:
                        identity = dict(basic_response(_read_frame(stream)).objects)
                for port in unknown_tcp_ports:
                    with socket.create_connection((TARGET, port), timeout=1, source_address=(PEER, 0)) as client:
                        assert client.recv(128) == b"opaque tcp"
                for port in unknown_udp_ports:
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
                        client.settimeout(1)
                        client.bind((PEER, 0))
                        client.sendto(b"lab datagram", (TARGET, port))
                        assert client.recvfrom(128)[0] == b"opaque udp"

                if not managed:
                    # Let the independent recorder drain and publish its receipts.
                    worker.join(.2)
                    stop.set()
                    worker.join(1)
                    assert not worker.is_alive() and all(frames.values())
                    for protocol, packets in frames.items():
                        partial = inbox / f".{protocol}.partial"
                        partial.write_bytes(pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 101) + b"".join(packets))
                        partial.rename(inbox / f"{protocol}.pcap")
                output, diagnostics = process.communicate(timeout=10)
                if process.returncode:
                    raise AssertionError(f"Assessment exit code {process.returncode}: {diagnostics.decode()}")
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()

        result = json.loads(output)
        coverage = result["assessment_state"]["coverage"]
        rows = {(row["transport"], row["port"]): row for row in coverage["services"]}
        assert {key: row["classification"] for key, row in rows.items()} == expected
        local_status = "excluded_in_lab" if method == "lab" else "monitor_scope"
        assert not result["observations"] and coverage["managed_inventory"]["local_listeners"] == local_status
        operational = result["identification"]["operational"]
        if managed:
            assert coverage["managed_inventory"]["managed_capture"] == "observed"
            assert not (root / "monitoring").exists() and not (root / "evidence").exists()
            receipt, = operational["sources"]
            assert receipt["adapter"] == "managed_passive_interface"
            assert not list(root.rglob("*.pcap"))
        else:
            assert coverage["managed_inventory"]["monitor"] == "receipts_available"
        assert all(any(state["state"] == "syn_ack_observed" for state in rows["tcp", port]["states"])
                   for port in (*http_ports, mp, *unknown_tcp_ports))
        assert all(any(state["state"] == "datagram_reply_pattern" for state in rows["udp", port]["states"])
                   for port in unknown_udp_ports)
        assert all(rows["tcp", port]["candidates"][0]["basis"] == "recorded_exchange" for port in http_ports)
        assert rows["tcp", mp]["candidates"][0]["basis"] == "recorded_exchange"
        fields = result["industrial"]["fields"]
        assert fields["manufacturer"]["value"] == identity[0] and fields["product_code"]["value"] == identity[1]
        assert fields["firmware"]["value"] is None
        if method in {"full", "lab"}:
            review = next(row for row in result["assessment_state"]["reviews"] if row["check"] == "firmware_advisories")
            assert review["status"] == "needs_evidence"
        assert silent.getsockname()[1] not in {port for transport, port in rows if transport == "tcp"}
        if managed and method != "lab":
            diagnostic = Path(__file__).resolve().parents[1] / "data/identification_fixtures/device.nodeset2.xml"
            check_output([*base, "config", "source", TARGET, "--diagnostic", str(diagnostic)], cwd=root, timeout=10)
            follow_up = json.loads(check_output([*base, TARGET, "--approve", "--format", "json"], cwd=root, timeout=10))
            fields = follow_up["industrial"]["fields"]
            assert fields["manufacturer"]["value"] == "Siemens"
            assert fields["software_version"]["value"] == "5.1.0" and fields["firmware"]["value"] is None
            assert not follow_up["observations"]
            detail, = follow_up["identification"]["operational"]["sources"]
            assert detail["adapter"] == "registered_engineering_export"
            print("Registered OPC UA export acquired with scoped provenance and firmware left unknown.")
        print(json.dumps({"ground_truth_services": len(expected) + 1, "services_with_observed_traffic": len(expected),
                          "inventory_matches": len(rows),
                          "known_protocol_matches": sum(row["classification"] != "unidentified" for row in rows.values()),
                          "unknown_services_preserved": sum(row["classification"] == "unidentified" for row in rows.values()),
                          "silent_services_outside_capture_coverage": 1, "assessment_target_connections": 0,
                          "captured_packets": sum(row["scoped_packets"] for row in operational["captures"]),
                          "method": method, "acquisition": "managed" if managed else "external_receipts"}, indent=2))


if __name__ == "__main__":
    flags = sys.argv[2:]
    method = "lab" if "--lab" in flags else "passive" if "--passive" in flags else "full"
    run(str(Path(sys.argv[1]).absolute()) if len(sys.argv) > 1 else "otsafe", managed="--managed" in flags, method=method)
