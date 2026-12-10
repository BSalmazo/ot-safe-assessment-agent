"""Verify installed lab discovery against separately configured loopback services."""
from contextlib import ExitStack
from http.server import HTTPServer
import json
from pathlib import Path
import socket
from socketserver import BaseRequestHandler, TCPServer
from subprocess import check_output
import sys
from tempfile import TemporaryDirectory
from threading import Thread

from src.industrial_lab import _Handler, _ModbusIdentityLab

TARGET = "127.0.0.73"


class ConnectionAudit:
    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(1)
        try:
            self.received.append(connection.recv(16, socket.MSG_PEEK))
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

        base = [entry, "--config", str(root / "config.json")]
        args = [TARGET, "--mode", "lab", "--format", "json"]
        scope = json.loads(check_output([*base, *args, "--review"], cwd=root, timeout=10))
        assert set(scope["tcp_ports"]) == expected_open.keys() | expected_refused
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
        assert services[8080]["candidates"][0]["application"] == "http"
        assert {item["basis"] for row in services.values() for item in row["candidates"]} == {"port_hint"}
        assert not result.get("device") and not result.get("identification")
        for server in (http, modbus, opaque):
            server.shutdown()
            assert server.received == [b""]
        assert not outside.received and 18082 not in observed
        report = check_output([*base, "reports", "--show", Path(result["report_path"]).name, "--export", "html"],
                              cwd=root, timeout=10, text=True)
        assert "Reconciled service inventory" in report and "port hint" in report and "18081/tcp" in report
        print(json.dumps({"approved_tcp_ports": len(scope["tcp_ports"]), "expected_open": len(expected_open),
                          "observed_open": len(opened),
                          "expected_refused": len(expected_refused), "observed_refused": len(refused),
                          "matched_category_candidates": len(expected_open), "connections_with_payload": 0,
                          "out_of_scope_listener_contacted": False, "html_report": "verified"}, indent=2))


if __name__ == "__main__":
    main(str(Path(sys.argv[1]).absolute()))
