"""Bounded local simulators plus offline comparison for operator-owned remote labs."""
from contextlib import contextmanager
from datetime import UTC, datetime
from hashlib import sha256
from http.client import HTTPConnection, HTTPSConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from ipaddress import ip_address, ip_network
from pathlib import Path
from tempfile import NamedTemporaryFile, TemporaryDirectory
from threading import Thread
from socketserver import BaseRequestHandler, TCPServer
from struct import pack
from time import monotonic, sleep
import json
import shutil
import socket
import ssl
import subprocess

from .industrial import Protocol, fields
from .target_evidence import read_evidence_json
from .modbus_evidence import basic_request, basic_response
from .external_lab import ADAPTERS, adapter_status, collect_external
from .industrial import Field

LOOPBACK = "127.0.0.1"
PRIVATE = tuple(map(ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")))
PROFILES = {
    Protocol.HTTP: ("Example Controls", "Edge Lab", "synthetic gateway"),
    Protocol.HTTPS: ("Northstar Automation", "Secure Lab", "synthetic controller"),
    Protocol.MQTT: ("Fixture Systems", "Telemetry Lab", "synthetic broker"),
    Protocol.MODBUS: ("Rivermill Instruments", "Modbus Lab", "synthetic controller"),
}
MARKER = b"OTSAFE-SYNTHETIC-LAB\n"


def _private(target):
    if not isinstance(target, str) or "%" in target:
        raise ValueError("A remote lab record requires one literal private IP.")
    value = ip_address(target)
    if not any(value in network for network in PRIVATE):
        raise ValueError("A remote lab record requires an exact RFC 1918 or ULA address.")
    return str(value)


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/health":
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(MARKER)))
        self.end_headers()
        self.wfile.write(MARKER)

    def log_message(self, format, *args):
        pass


class _LabHTTPServer(HTTPServer):
    def __init__(self, tls):
        self.tls = tls
        super().__init__((LOOPBACK, 0), _Handler)

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(2)
        if self.tls is not None:
            try:
                connection = self.tls.wrap_socket(connection, server_side=True)
            except OSError:
                connection.close()
                raise
        return connection, address


@contextmanager
def _http(listener_tls=None):
    with _LabHTTPServer(listener_tls) as server:
        worker = Thread(target=server.serve_forever, kwargs={"poll_interval": .025}, daemon=True)
        worker.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            worker.join(timeout=2)


def _http_check(adapter, root):
    if adapter is Protocol.HTTPS:
        executable = shutil.which("openssl")
        if not executable:
            raise ValueError("The HTTPS lab requires the optional OpenSSL executable.")
        cert, key = root / "lab.crt", root / "lab.key"
        subprocess.run(
            [executable, "req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
             "-subj", "/CN=OT Safe Synthetic Lab", "-addext", "subjectAltName=IP:127.0.0.1",
             "-keyout", str(key), "-out", str(cert)],
            check=True, capture_output=True, timeout=10,
        )
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(cert, key)
        verifier = ssl.create_default_context(cafile=str(cert))
    else:
        server_context = verifier = None

    with _http(server_context) as port:
        connection = (HTTPSConnection(LOOPBACK, port, context=verifier, timeout=2) if verifier
                      else HTTPConnection(LOOPBACK, port, timeout=2))
        try:
            connection.connect()
            transport = {"encryption": "unencrypted"}
            if verifier:
                peer = connection.sock.getpeercert()
                transport = {
                    "encryption": "encrypted",
                    "tls_version": connection.sock.version(),
                    "cipher": connection.sock.cipher()[0],
                    "certificate_sha256": sha256(connection.sock.getpeercert(binary_form=True)).hexdigest(),
                    "certificate_subject": peer["subject"][0][0][1],
                    "certificate_issuer": peer["issuer"][0][0][1],
                    "certificate_not_after": peer["notAfter"],
                    "security_configuration": "TLS certificate chain and loopback IP verified",
                }
            connection.request("GET", "/health")
            response = connection.getresponse()
            if response.status != 200 or response.read(len(MARKER) + 1) != MARKER:
                raise ValueError("The loopback simulator did not return its synthetic marker.")
            return transport, "Python HTTPServer"
        finally:
            connection.close()


@contextmanager
def _mosquitto(root, executable):
    with socket.socket() as reserve:
        reserve.bind((LOOPBACK, 0))
        port = reserve.getsockname()[1]
    config = root / "mosquitto.conf"
    config.write_text(f"listener {port} {LOOPBACK}\nallow_anonymous true\npersistence false\n", encoding="ascii")
    with subprocess.Popen([executable, "-c", str(config)], stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as process:
        try:
            yield port, process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    process.kill()


def _mqtt_check(root):
    executable = shutil.which("mosquitto")
    if not executable:
        raise ValueError("The MQTT lab requires the optional Mosquitto executable.")
    with _mosquitto(root, executable) as (port, process):
        deadline = monotonic() + 4
        while process.poll() is None and monotonic() < deadline:
            try:
                connection = socket.create_connection((LOOPBACK, port), timeout=.4)
            except ConnectionRefusedError:
                sleep(.04)
                continue
            with connection, connection.makefile("rb") as stream:
                # A normal clean MQTT 3.1.1 session handshake, with no subscription or publish.
                connection.sendall(b"\x10\x10\x00\x04MQTT\x04\x02\x00\x05\x00\x04otsf")
                if stream.read(4) != b"\x20\x02\x00\x00" or process.poll() is not None:
                    raise ValueError("The loopback MQTT broker did not accept the clean session.")
                connection.sendall(b"\xe0\x00")
                return {"encryption": "unencrypted", "protocol_variant": "MQTT 3.1.1"}, "Eclipse Mosquitto"
    raise ValueError("Mosquitto did not start on the isolated listener.")


def _frame(transaction, unit, pdu):
    return pack("!HHHB", transaction, 0, len(pdu) + 1, unit) + pdu


def _read_frame(stream):
    header = stream.read(6)
    if len(header) != 6:
        return b""
    length = int.from_bytes(header[4:6], "big")
    return header + stream.read(length) if 5 <= length <= 254 else b""


class _ModbusIdentityLab(BaseRequestHandler):
    def handle(self):
        self.request.settimeout(1)
        with self.request.makefile("rb") as stream:
            query = basic_request(_read_frame(stream))
        if query is None:
            return
        vendor, product, _ = PROFILES[Protocol.MODBUS]
        values = (vendor.encode("ascii"), product.encode("ascii"), b"1.0")
        objects = b"".join(bytes((index, len(value))) + value for index, value in enumerate(values))
        self.request.sendall(_frame(query.transaction, query.unit, bytes.fromhex("2b0e0101000003") + objects))


def _modbus_check(_root):
    with TCPServer((LOOPBACK, 0), _ModbusIdentityLab) as server:
        worker = Thread(target=server.serve_forever, kwargs={"poll_interval": .025}, daemon=True)
        worker.start()
        try:
            with socket.create_connection(server.server_address, timeout=1) as connection:
                connection.sendall(_frame(1, 1, bytes.fromhex("2b0e0100")))
                with connection.makefile("rb") as stream:
                    response = basic_response(_read_frame(stream))
            if response is None or response.transaction != 1 or response.unit != 1:
                raise ValueError("The synthetic Modbus identity response could not be matched.")
            values = dict(response.objects)
            vendor, product, _ = PROFILES[Protocol.MODBUS]
            if (values[0], values[1], values[2]) != (vendor, product, "1.0"):
                raise ValueError("The synthetic Modbus identity did not match ground truth.")
            return {"manufacturer": values[0], "product_family": values[1], "device_revision": values[2],
                    "encryption": "unencrypted", "protocol_variant": "Basic Device Identification"}, "Modbus loopback fixture"
        finally:
            server.shutdown()
            worker.join(timeout=2)


def list_adapters():
    return {
        **adapter_status(),
        Protocol.MODBUS: {"available": True, "backend": "Read-only synthetic responder",
                          "operation": "Basic Device Identification"},
        Protocol.HTTP: {"available": True, "backend": "Python HTTPServer", "operation": "GET /health"},
        Protocol.HTTPS: {"available": bool(shutil.which("openssl")), "backend": "Python/OpenSSL",
                         "operation": "Verified TLS and GET /health"},
        Protocol.MQTT: {"available": bool(shutil.which("mosquitto")), "backend": "Mosquitto",
                        "operation": "Clean CONNECT/CONNACK and DISCONNECT"},
    }


def run_lab(adapter, *, record_for=None):
    if adapter in ADAPTERS:
        return _run_external(adapter, record_for)
    adapter = Protocol(adapter)
    if adapter not in PROFILES:
        raise ValueError("This protocol has no runnable local lab adapter.")
    target = _private(record_for) if record_for else LOOPBACK
    vendor, family, category = PROFILES[adapter]
    with TemporaryDirectory(prefix="otsafe-lab-") as directory:
        root = Path(directory)
        try:
            if adapter is Protocol.MODBUS:
                observed, implementation = _modbus_check(root)
            elif adapter is Protocol.MQTT:
                observed, implementation = _mqtt_check(root)
            else:
                observed, implementation = _http_check(adapter, root)
        except (OSError, subprocess.SubprocessError) as error:
            raise ValueError("The loopback simulator could not complete its validation.") from error
    values = {"manufacturer": vendor, "product_family": family, "device_category": category,
              "protocol_family": adapter, **observed}
    if adapter is not Protocol.MODBUS:
        values["firmware"] = "1.0"
    fields(values)
    record = {
        "schema_version": 1, "target": target,
        "records": [
            {"fields": values, "source": "simulated", "reference": f"{implementation} loopback validation",
             "observed_at": datetime.now(UTC).isoformat()},
        ],
    }
    return {"adapter": adapter, "listener": LOOPBACK, "result": "passed", "evidence": record}


def _run_external(adapter, record_for):
    target = _private(record_for) if record_for else LOOPBACK
    scenario = ADAPTERS[adapter]
    start = monotonic()
    with TemporaryDirectory(prefix="otsafe-external-lab-") as directory:
        observed, implementation = collect_external(adapter, Path(directory))
    values = fields(observed)
    checks = [
        {"field": field, "expected": expected, "actual": values.get(field),
         "status": "missing" if field not in values else "match" if values[field] == expected else "mismatch"}
        for field, expected in scenario.expected.items()
    ]
    match = sum(row["status"] == "match" for row in checks)
    reference = f"{implementation} loopback diagnostic · {scenario.operation}"
    benchmark = {
        "checks": checks, "correct": match, "expected": len(checks),
        "missing": sum(row["status"] == "missing" for row in checks),
        "incorrect": sum(row["status"] == "mismatch" for row in checks),
        "unobserved_fields": [field for field in Field if field not in values],
        "duration_ms": round((monotonic() - start) * 1000, 1),
        "provenance": reference,
    }
    evidence = {"schema_version": 1, "target": target, "records": [
        {"fields": values, "source": "simulated", "reference": reference,
         "observed_at": datetime.now(UTC).isoformat(),
         **({"validation": "loopback_diagnostic"} if match == len(checks) else {})},
    ]}
    return {"adapter": adapter, "listener": LOOPBACK, "result": "passed" if match == len(checks) else "mismatch",
            "device_name": scenario.title.split(" · ", 1)[1], "benchmark": benchmark, "evidence": evidence}


def save_record(path, report):
    with NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8") as file:
        json.dump(report["evidence"], file, indent=2)
        file.write("\n")
        file.flush()
        path.hardlink_to(file.name)


def compare_recordings(manifest_path, evidence_path):
    """Compare local files only. The remote lab operator exports its own synthetic record."""
    from .industrial import Source, import_evidence, summarize

    manifest = read_evidence_json(manifest_path)
    if (not isinstance(manifest, dict) or set(manifest) != {"schema_version", "target", "adapter", "expected"}
            or type(manifest["schema_version"]) is not int or manifest["schema_version"] != 1):
        raise ValueError("Invalid remote lab manifest.")
    target = _private(manifest["target"])
    adapter = manifest["adapter"]
    protocol = ADAPTERS[adapter].protocol if isinstance(adapter, str) and adapter in ADAPTERS else Protocol(adapter)
    if adapter not in ADAPTERS and protocol not in PROFILES:
        raise ValueError("Unsupported remote lab adapter.")
    expectations = fields(manifest["expected"])
    if expectations.get("protocol_family") != protocol:
        raise ValueError("The ground truth must name the exact lab protocol.")
    imported = import_evidence(evidence_path, target)
    if any(record.source is not Source.SIMULATED for record in imported):
        raise ValueError("Remote lab comparison requires synthetic records.")
    actual = summarize(imported)
    checks = [
        {"field": field, "expected": expected, "actual": actual[field]["value"],
         "status": "match" if actual[field]["value"] == expected else "mismatch"}
        for field, expected in expectations.items()
    ]
    return {"adapter": adapter, "mode": "remote_recorded", "checks": checks,
            "result": "passed" if all(row["status"] == "match" for row in checks) else "mismatch"}
