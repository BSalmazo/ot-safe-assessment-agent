"""Verify installed lab discovery against separately configured loopback services."""
import argparse
from contextlib import contextmanager, ExitStack
from http.server import HTTPServer
from ipaddress import ip_address
import json
from pathlib import Path
import socket
from socketserver import BaseRequestHandler, TCPServer
from subprocess import check_output, run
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
    allow_reuse_address = True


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


@contextmanager
def laboratory():
    if [name for _, name in socket.if_nameindex()] != ["lo"]:
        raise SystemExit("Start the lab using lab-workbench.sh to keep its services disconnected.")
    with ExitStack() as cleanup:
        http = cleanup.enter_context(HTTP((TARGET, 8080), _Handler))
        modbus = cleanup.enter_context(TCP((TARGET, 502), _ModbusIdentityLab))
        opaque = cleanup.enter_context(TCP((TARGET, 18081), Opaque))
        outside = cleanup.enter_context(TCP((TARGET, 18082), Opaque))
        servers = (http, modbus, opaque, outside)
        for server in servers:
            server.received = []
            Thread(target=server.serve_forever, kwargs={"poll_interval": .025}, daemon=True).start()
            cleanup.callback(server.shutdown)
        yield servers


def validate(entry):
    expected_open = {502: "industrial", 8080: "non_industrial", 18081: "unidentified"}
    expected_refused = {102, 1883, 4840, 8443, 44818}
    with TemporaryDirectory() as working, laboratory() as servers, ExitStack() as cleanup:
        root = Path(working)
        http, modbus, opaque, outside = servers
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
        assert "Managed Nmap" in scope["operation"] and scope["lab_readiness"] == "available"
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
        report_path = Path(result["report_path"])
        persisted = json.loads(report_path.read_text())
        assert not persisted.get("device") and not persisted["confirmed_findings"]
        assert persisted["capabilities"]["protocol_detection"] == "port_hints_only"
        state = result["assessment_state"]
        assert not state["coverage"]["historical_protocols"]
        assert "unidentified endpoints" in state["coverage"]["inventory_next_step"]
        assert "engineering export" in state["coverage"]["identity_next_step"]
        assert "official CVE records" in state["coverage"]["advisory_next_step"]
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
        copilot = check_output([*base, "chat", result["run_id"], "--topic", "protocol"], cwd=root, timeout=10, text=True)
        assert "Managed Nmap" in copilot and "port hypotheses" in copilot
        report = check_output([*base, "reports", "--show", report_path.name, "--export", "html"],
                              cwd=root, timeout=10, text=True)
        assert "Reconciled service inventory" in report and "port hint" in report and "18081/tcp" in report
        assert source["sha256"] in report and "Managed Nmap" in report
        print(json.dumps({"approved_tcp_ports": len(scope["tcp_ports"]), "expected_open": len(expected_open),
                          "observed_open": len(opened),
                          "expected_refused": len(expected_refused), "observed_refused": len(refused),
                          "matched_category_candidates": len(expected_open), "connections_with_payload": 0,
                          "out_of_scope_listener_contacted": False, "html_report": "verified",
                          "managed_tool": source["adapter"], "tool_version": source["tool_version"], "source_sha256": source["sha256"],
                          "open_ports": sorted(opened), "refused_ports": sorted(refused),
                          "unidentified_services": [18081]}, indent=2))


def screenshots(output, evidence_files=()):
    """Drive the installed terminal by keyboard in the disconnected fixture."""
    import asyncio

    from textual.widgets import Input, TabbedContent
    from src.tui import OperatorApp

    async def capture(config, size):
        app = OperatorApp(config, start_in_assessment=True)
        prefix = f"{size[0]}x{size[1]}"

        def save(view):
            app.save_screenshot(f"{prefix}-{view}.svg", path=str(output))

        async with app.run_test(size=size) as pilot:
            await pilot.pause()
            assert app.focused.id == "target-ip"
            save("assessment")
            await pilot.press(*TARGET, "tab", "enter", "end", "enter", "shift+tab", "enter")
            assert app.reviewed and app.reviewed[1].request.lab_discovery
            save("scope")
            await pilot.press("shift+tab", "enter")
            for _ in range(120):
                if app.last_result:
                    break
                await pilot.pause(.05)
            result = app.last_result
            assert result and result.run.status == "succeeded"
            state = result.assessment_state
            assert len(state["coverage"]["services"]) == 8
            nmap = next(row for row in state["operations"] if row["tool"] == "Nmap")
            assert nmap["status"] == "completed" and nmap["observations"] == 8
            save("overview")
            from xml.etree import ElementTree
            overview = " ".join(
                "".join(node.itertext()).replace("\xa0", " ").strip()
                for node in ElementTree.parse(output / f"{prefix}-overview.svg").findall(
                    ".//{http://www.w3.org/2000/svg}text"
                )
            )
            assert "Ports checked 8" in overview and "Nmap" in overview
            if evidence_files:
                assert "Protocols modbus tcp" in overview and "TShark" in overview
            await pilot.press("escape")
            assert app.focused.id == "navigation"
            await pilot.press("down", "enter", "up", "enter")
            assert app.focused.id == "navigation" and app.query_one("#pages").current == "progress"
            assert await pilot.click("#go-services")
            save("services")
            assert await pilot.click("#go-reports")
            assert app.report_data and app.report_data["run_id"] == result.run.run_id
            save("technical-details")
            app.query_one("#report-tabs", TabbedContent).active = "report-advanced"
            await pilot.pause()
            assert await pilot.click("#export-html")
            destination = output / f"{prefix}-assessment.html"
            app.screen.query_one("#export-path", Input).value = str(destination)
            await pilot.press("enter")
            assert "Inventory source provenance" in destination.read_text()
            await pilot.press("escape", "down", "down", "down", "enter")
            assert app.focused.id == "navigation" and app.query_one("#pages").current == "dependencies"
            print(f"Installed Nmap assessment, navigation, screenshots and export passed at {prefix}.")

    output.mkdir(parents=True, exist_ok=True)
    for size in ((80, 24), (100, 30), (120, 40)):
        with TemporaryDirectory() as working, laboratory():
            root = Path(working)
            if evidence_files:
                inbox = root / "evidence" / TARGET
                inbox.mkdir(parents=True)
                for name, payload in evidence_files:
                    (inbox / name).write_bytes(payload)
            asyncio.run(capture(root / "config.json", size))


def interactive(entry):
    with laboratory():
        print(f"Lab target IP: {TARGET}", flush=True)
        print("Open Assessment and choose Isolated Lab. Review the scope before approving.",
              flush=True)
        print("Open Results to review the inventory. Details provides report export.", flush=True)
        return run([entry], check=False).returncode


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("entry", type=Path)
    parser.add_argument("--interactive", action="store_true")
    parser.add_argument("--screenshots", type=Path)
    args = parser.parse_args()
    entry = str(args.entry.absolute())
    if args.interactive:
        raise SystemExit(interactive(entry))
    if args.screenshots:
        screenshots(args.screenshots)
    else:
        validate(entry)
