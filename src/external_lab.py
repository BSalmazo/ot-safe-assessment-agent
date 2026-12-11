"""Optional, self-hosted simulator adapters. No caller-supplied network endpoints."""
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from importlib.metadata import version
from importlib.util import find_spec
from ipaddress import ip_address
from pathlib import Path
import asyncio
import socket

from .industrial import Protocol
from .modbus_evidence import basic_request, basic_response

LOOPBACK = "127.0.0.1"
DI_NAMESPACE = "http://opcfoundation.org/UA/DI/"
FIXTURE_NAMESPACE = "urn:otsafe:synthetic:diagnostics"


@dataclass(frozen=True)
class ExternalAdapter:
    title: str
    package: str
    protocol: Protocol
    operation: str
    expected: dict[str, str]


_UA_FIELDS = {
    "manufacturer": "Northstar Automation",
    "product_family": "Vector UA",
    "device_category": "synthetic controller",
    "hardware_model": "Vector UA 7",
    "product_code": "LAB-UA-007",
    "hardware_revision": "H2",
    "software_version": "4.3.2",
    "firmware": "2.7.1",
    "protocol_family": Protocol.OPC_UA,
}
ADAPTERS = {
    "snap7": ExternalAdapter(
        "Python-Snap7 · Classic S7 fixture", "snap7", Protocol.S7, "Read CPU and module identification",
        {"cpu_model": "CPU 315-2 PN/DP", "order_number": "6ES7 315-2EH14-0AB0",
         "firmware": "3.3.0", "protocol_family": Protocol.S7},
    ),
    "pymodbus": ExternalAdapter(
        "PyModbus · Bench Modbus Controller", "pymodbus", Protocol.MODBUS, "Read Basic Device Identification",
        {"manufacturer": "Rivermill Instruments", "product_code": "LAB-MB-701",
         "device_revision": "3.2", "protocol_family": Protocol.MODBUS, "encryption": "unencrypted"},
    ),
    "asyncua": ExternalAdapter(
        "asyncua · Vector UA 7 (plain)", "asyncua", Protocol.OPC_UA, "Read DI and firmware diagnostics",
        {**_UA_FIELDS, "encryption": "unencrypted", "security_configuration": "None | None"},
    ),
    "asyncua_secure": ExternalAdapter(
        "asyncua · Vector UA 7 (encrypted)", "asyncua", Protocol.OPC_UA,
        "Read DI and firmware over a pinned SignAndEncrypt channel",
        {**_UA_FIELDS, "encryption": "encrypted",
         "security_configuration": "SignAndEncrypt | Basic256Sha256"},
    ),
}


def adapter_status():
    return {
        name: {"available": find_spec(adapter.package) is not None, "backend": adapter.title,
               "operation": adapter.operation}
        for name, adapter in ADAPTERS.items()
    }


def _snap7():
    from snap7.client import Client
    from snap7.server import Server
    from snap7.type import Parameter

    server = Server(log=False)
    client = Client(auto_reconnect=False, heartbeat_interval=0)
    client.use_optimizer = False
    for setting in (Parameter.PingTimeout, Parameter.SendTimeout, Parameter.RecvTimeout):
        client.set_param(setting, 1000)
    try:
        # Keep the OS-assigned port owned by this newly created listener.
        server.start_to(LOOPBACK, 0)
        host, port = server.server_socket.getsockname()
        if host != LOOPBACK:
            raise ValueError("The S7 simulator did not bind to loopback.")
        client.connect(LOOPBACK, 0, 2, tcp_port=port)
        cpu = client.get_cpu_info()
        module = client.get_order_code()
        observed = {"protocol_family": Protocol.S7, "protocol_variant": "Classic S7 SZL diagnostics"}
        if cpu.ModuleTypeName:
            observed["cpu_model"] = cpu.ModuleTypeName.decode("ascii").strip()
        if module.OrderCode:
            observed["order_number"] = module.OrderCode.decode("ascii").strip()
            observed["firmware"] = f"{module.V1}.{module.V2}.{module.V3}"
        return observed
    finally:
        try:
            client.disconnect()
        finally:
            server.destroy()


async def _pymodbus(expected):
    from pymodbus.client import AsyncModbusTcpClient
    from pymodbus.pdu.device import ModbusDeviceIdentification
    from pymodbus.server import ModbusTcpServer
    from pymodbus.simulator import DataType, SimData, SimDevice

    identity = ModbusDeviceIdentification(info={
        0: expected["manufacturer"], 1: expected["product_code"], 2: expected["device_revision"],
    })
    fixture = SimDevice(1, [SimData(0, values=0, datatype=DataType.REGISTERS, readonly=True)], identity=identity)
    server = ModbusTcpServer(fixture, identity=identity, address=(LOOPBACK, 0))
    try:
        await server.serve_forever(background=True)
        host, port = server.transport.sockets[0].getsockname()
        if host != LOOPBACK:
            raise ValueError("The Modbus simulator did not bind to loopback.")
        sent, received = bytearray(), bytearray()

        def trace(sending, packet):
            destination = sent if sending else received
            if len(destination) + len(packet) > 260:
                raise ValueError("The synthetic Modbus exchange exceeded its frame budget.")
            destination.extend(packet)
            return packet

        client = AsyncModbusTcpClient(LOOPBACK, port=port, timeout=1, retries=0, trace_packet=trace)
        try:
            if not await client.connect():
                raise ValueError("The PyModbus loopback listener was not ready.")
            response = await client.read_device_information(read_code=1, object_id=0, device_id=1)
            if response.isError() or response.more_follows:
                raise ValueError("PyModbus did not return a complete Basic Device Identification response.")
            query = basic_request(bytes(sent))
            wire = basic_response(bytes(received))
            if query is None or wire is None or (query.transaction, query.unit) != (wire.transaction, wire.unit):
                raise ValueError("The wire framing did not match the Modbus diagnostic exchange.")
            decoded_objects = dict(wire.objects)
            if any(response.information.get(field) != value.encode("ascii") for field, value in decoded_objects.items()):
                raise ValueError("The client and offline Modbus decoder disagree.")
            values = {
                name: decoded_objects[identifier]
                for identifier, name in enumerate(("manufacturer", "product_code", "device_revision"))
                if identifier in decoded_objects
            }
            return values | {"protocol_family": Protocol.MODBUS, "encryption": "unencrypted",
                             "protocol_variant": "Basic Device Identification"}
        finally:
            client.close()
    finally:
        await server.shutdown()


def _issue_certificate(directory, name, application_uri):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(UTC)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(hours=4))
            .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(application_uri),
                                                       x509.IPAddress(ip_address(LOOPBACK)),
                                                       x509.DNSName(socket.gethostname())]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH,
                                                 ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
            .sign(key, hashes.SHA256()))
    key_path = directory / (name + ".pem")
    with key_path.open("xb") as file:
        key_path.chmod(0o600)
        file.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()))
    cert_data = cert.public_bytes(serialization.Encoding.DER)
    return cert, cert_data, key_path


async def _asyncua(expected, root: Path, *, secure: bool):
    from asyncua import Client, Server, ua
    from asyncua.crypto.security_policies import SecurityPolicyBasic256Sha256
    from cryptography.hazmat.primitives import hashes

    server_uri, client_uri = "urn:otsafe:synthetic:server", "urn:otsafe:synthetic:client"
    server = Server()
    await server.init()
    await server.set_application_uri(server_uri)
    server.set_endpoint(f"opc.tcp://{LOOPBACK}:0/otsafe/")
    server.set_identity_tokens([ua.AnonymousIdentityToken])
    if secure:
        cert, cert_data, server_key = _issue_certificate(root, "OTS Synthetic UA Server", server_uri)
        client_cert, client_data, client_key = _issue_certificate(root, "OTS Synthetic UA Client", client_uri)
        await server.load_certificate(cert_data)
        await server.load_private_key(server_key)

        async def verify_lab_client(peer, _description):
            if (peer.fingerprint(hashes.SHA256()) != client_cert.fingerprint(hashes.SHA256())
                    or not peer.not_valid_before_utc <= datetime.now(UTC) <= peer.not_valid_after_utc):
                raise ua.UaStatusCodeError(ua.StatusCodes.BadCertificateUntrusted)

        server.set_certificate_validator(verify_lab_client)
        server.set_security_policy([ua.SecurityPolicyType.Basic256Sha256_SignAndEncrypt])
    else:
        server.set_security_policy([ua.SecurityPolicyType.NoSecurity])

    di = await server.register_namespace(DI_NAMESPACE)
    custom = await server.register_namespace(FIXTURE_NAMESPACE)
    device = await server.nodes.objects.add_object(ua.NodeId("fixture-device", custom), "Vector UA 7")
    properties = {
        "manufacturer": (di, "Manufacturer"), "hardware_model": (di, "Model"),
        "product_code": (di, "ProductCode"), "hardware_revision": (di, "HardwareRevision"),
        "software_version": (di, "SoftwareRevision"), "firmware": (custom, "FirmwareRevision"),
        "product_family": (custom, "ProductFamily"), "device_category": (custom, "DeviceCategory"),
    }
    nodes = {
        name: await device.add_property(ua.NodeId(prop, namespace), ua.QualifiedName(prop, namespace), expected[name])
        for name, (namespace, prop) in properties.items()
    }
    async with server:
        if server.bserver.hostname != LOOPBACK or not server.bserver.port:
            raise ValueError("The OPC UA simulator did not bind to loopback.")
        client = Client(f"opc.tcp://{LOOPBACK}:{server.bserver.port}/otsafe/", timeout=3)
        client.application_uri = client_uri
        client.session_timeout = 10_000
        if secure:
            await client.set_security(SecurityPolicyBasic256Sha256, client_data, client_key,
                                      server_certificate=cert_data, mode=ua.MessageSecurityMode.SignAndEncrypt)
        async with client:
            di_remote = await client.get_namespace_index(DI_NAMESPACE)
            custom_remote = await client.get_namespace_index(FIXTURE_NAMESPACE)
            if (di_remote, custom_remote) != (di, custom):
                raise ValueError("The OPC UA fixture returned unexpected namespace bindings.")
            values = await client.read_values([client.get_node(node.nodeid) for node in nodes.values()])
            mode = client.security_policy.Mode
            policy = client.security_policy.URI.rpartition("#")[2]
            if mode not in {ua.MessageSecurityMode.None_, ua.MessageSecurityMode.SignAndEncrypt}:
                raise ValueError("Unexpected OPC UA channel protection mode.")
            observed = dict(zip(nodes, values, strict=True))
            observed.update(protocol_family=Protocol.OPC_UA,
                            encryption="encrypted" if mode == ua.MessageSecurityMode.SignAndEncrypt else "unencrypted",
                            security_configuration=f"{mode.name.rstrip('_')} | {policy}",
                            protocol_variant="OPC UA Binary")
            if secure:
                fingerprint = cert.fingerprint(hashes.SHA256()).hex()
                observed.update(certificate_sha256=fingerprint, certificate_subject=cert.subject.rfc4514_string(),
                                certificate_issuer=cert.issuer.rfc4514_string(),
                                certificate_not_after=cert.not_valid_after_utc.isoformat())
            return observed


def collect_external(name, root):
    adapter = ADAPTERS[name]
    if find_spec(adapter.package) is None:
        raise ValueError("Install the optional simulator dependencies to use this lab adapter.")

    async def collect():
        async with asyncio.timeout(18):
            if name == "pymodbus":
                return await _pymodbus(adapter.expected)
            return await _asyncua(adapter.expected, root, secure=name == "asyncua_secure")

    distribution = "python-snap7" if name == "snap7" else adapter.package
    try:
        observed = _snap7() if name == "snap7" else asyncio.run(collect())
        return observed, f"{distribution} {version(distribution)}"
    except Exception as error:
        raise ValueError(f"{adapter.package} loopback diagnostic validation could not complete.") from error
