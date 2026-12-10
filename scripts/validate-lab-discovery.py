"""Verify installed lab discovery against separately configured loopback services."""
from contextlib import ExitStack
from http.server import HTTPServer
from ipaddress import ip_address
import json
from pathlib import Path
import socket
from socketserver import BaseRequestHandler, TCPServer
from subprocess import check_output
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread

from src.industrial_lab import _Handler, _ModbusIdentityLab

TARGET = "127.0.0.73"


class ConnectionAudit:
    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(1)
        try:
            self.received.append(connection.recv(16, socket.MSG_PEEK))
        except ConnectionResetError:
            self.received.append(None)
        except OSError:
            connection.close()
            raise
        return connection, address


class HTTP(ConnectionAudit, HTTPServer):
    pass


class TCP(ConnectionAudit, TCPServer):
    pass


class Opaque(BaseRequestHandler):
    def handle(self):
        pass


def audit_wire(listener, stop, seen_ports, payload_ports):
    """Audit the lab traffic only. These observations never enter OT Safe."""
    address = ip_address(TARGET).packed
    while not stop.is_set():
        try:
            packet, origin = listener.recvfrom(65535)
        except TimeoutError:
            continue
        if (origin[2] == socket.PACKET_OUTGOING or len(packet) < 40 or packet[0] >> 4 != 4
                or packet[9] != 6 or packet[16:20] != address):
            continue
        ip_length = (packet[0] & 15) * 4
        tcp_length = (packet[ip_length + 12] >> 4) * 4
        port = int.from_bytes(packet[ip_length + 2:ip_length + 4], "big")
        seen_ports.add(port)
        if int.from_bytes(packet[2:4], "big") > ip_length + tcp_length:
            payload_ports.add(port)


def main(entry):
    assert [name for _, name in socket.if_nameindex()] == ["lo"]
    expected_open = {502: "industrial", 8080: "non_industrial", 18081: "unidentified"}
    expected_refused = {102, 1883, 4840, 8443, 44818}
    with TemporaryDirectory() as working, ExitStack() as cleanup:
        root = Path(working)
        http = cleanup.enter_context(HTTP((TARGET, 8080), _Handler))
        modbus = cleanup.enter_context(TCP((TARGET, 502), _ModbusIdentityLab))
        opaque = cleanup.enter_context(TCP((TARGET, 18081), Opaque))
        outside = cleanup.enter_context(TCP((TARGET, 18082), Opaque))
        for server in (http, modbus, opaque, outside):
            server.received = []
            Thread(target=server.serve_forever, kwargs={"poll_interval": .025}, daemon=True).start()
            cleanup.callback(server.shutdown)
        listener = cleanup.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800)))
        listener.bind(("lo", 0x0800))
        listener.settimeout(.1)
        stop, seen_ports, payload_ports = Event(), set(), set()
        auditor = Thread(target=audit_wire, args=(listener, stop, seen_ports, payload_ports), daemon=True)
        auditor.start()
        cleanup.callback(auditor.join, 1)
        cleanup.callback(stop.set)

        base = [entry, "--config", str(root / "config.json")]
        args = [TARGET, "--mode", "lab", "--format", "json"]
        scope = json.loads(check_output([*base, *args, "--review"], cwd=root, timeout=10))
        assert set(scope["tcp_ports"]) == expected_open.keys() | expected_refused
        assert "Managed Nmap" in scope["operation"]
        assert not list(root.iterdir())
        assert not any(server.received for server in (http, modbus, opaque, outside))

        result = json.loads(check_output([*base, *args, "--approve"], cwd=root, timeout=10))
        services = {row["port"]: row for row in result["assessment_state"]["coverage"]["services"]}
        observed = {row["port"]: row["state"] for row in result["observations"]}
        opened = {port for port, state in observed.items() if state == "open"}
        refused = {port for port, state in observed.items() if state == "refused"}
        assert opened == expected_open.keys() and refused == expected_refused
        assert {port: services[port]["classification"] for port in expected_open} == expected_open
        assert services[502]["candidates"][0]["application"] == "modbus_tcp"
        assert services[8080]["candidates"][0]["application"] == "http-proxy"
        assert {item["basis"] for row in services.values() for item in row["candidates"]} == {"port_hint"}
        assert not result.get("device")
        source, = result["identification"]["inventory"]["sources"]
        assert source["adapter"] == "managed_nmap" and source["origin"] == "live"
        assert source["tool_version"] and len(source["sha256"]) == 64
        for server in (http, modbus, opaque):
            server.shutdown()
            assert len(server.received) == 1 and not server.received[0]
        auditor.join(.2)
        stop.set()
        auditor.join(1)
        assert not auditor.is_alive() and not payload_ports
        assert seen_ports == expected_open.keys() | expected_refused
        assert not outside.received and 18082 not in observed
        report = check_output([*base, "reports", "--show", Path(result["report_path"]).name, "--export", "html"],
                              cwd=root, timeout=10, text=True)
        assert "Reconciled service inventory" in report and "port hint" in report and "18081/tcp" in report
        print(json.dumps({"approved_tcp_ports": len(scope["tcp_ports"]), "expected_open": len(expected_open),
                          "observed_open": len(opened),
                          "expected_refused": len(expected_refused), "observed_refused": len(refused),
                          "matched_category_candidates": len(expected_open), "connections_with_payload": 0,
                          "out_of_scope_listener_contacted": False, "html_report": "verified",
                          "managed_tool": source["adapter"], "tool_version": source["tool_version"]}, indent=2))


if __name__ == "__main__":
    main(str(Path(sys.argv[1]).absolute()))
