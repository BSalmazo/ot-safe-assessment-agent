"""Bounded offline adapters for third-party inventory and traffic records."""
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from ipaddress import ip_address
import json
from pathlib import Path
import re
import xml.etree.ElementTree as ET

from .industrial import Protocol
from .local_evidence import read_regular_file

MAX_BYTES = 2 * 1024 * 1024
MAX_ROWS = 8000
MAX_ENDPOINTS = 128
FORMATS = ("nmap", "tshark", "zeek", "suricata")
TRANSPORTS = {"tcp", "udp", "sctp"}
STATES = {"open", "closed", "filtered", "unfiltered", "open|filtered", "closed|filtered"}
PROTOCOLS = {item.value: item for item in Protocol if item != Protocol.UNKNOWN} | {
    "s7comm-plus": Protocol.S7_PLUS, "s7comm_plus": Protocol.S7_PLUS,
    "modbus": Protocol.MODBUS, "modbus-tcp": Protocol.MODBUS, "mbtcp": Protocol.MODBUS,
    "opcua": Protocol.OPC_UA, "enip": Protocol.ENIP, "bacapp": Protocol.BACNET,
    "bacnet": Protocol.BACNET, "iec104": Protocol.IEC104, "iec60870_104": Protocol.IEC104,
    "pn_io": Protocol.PROFINET, "omron": Protocol.FINS,
}
GENERAL_APPLICATIONS = frozenset({
    "dns", "ssh", "tls", "ntp", "dhcp", "dhcpv6", "ftp", "smtp", "imap", "pop3", "smb", "ldap",
    "rdp", "http2", "http3", "quic", "snmp", "sip", "telnet", "kerberos",
    "http", "https", "mqtt", "mqtts",
})
DECODER_APPLICATIONS = {label: label for label in GENERAL_APPLICATIONS} | PROTOCOLS | {"ssl": "tls"}
SERVICE_NAMES = DECODER_APPLICATIONS | {
    label: label for label in ("domain", "ssl", "microsoft-ds", "ms-wbt-server", "s7", "iso-tsap",
                              "http-proxy", "http-alt")
} | {"mbap": Protocol.MODBUS, "opcua-tcp": Protocol.OPC_UA, "EtherNetIP-2": Protocol.ENIP, "https-alt": Protocol.HTTPS}
INDUSTRIAL_APPLICATIONS = frozenset(PROTOCOLS.values()) - GENERAL_APPLICATIONS


def inventory_class(row):
    application = row.get("application")
    if not application or row["basis"] == "transport_envelope" or application in {"iso-tsap", "s7"}:
        return "unidentified"
    return "industrial" if application in INDUSTRIAL_APPLICATIONS else "non_industrial"


@dataclass(frozen=True)
class Endpoint:
    side: str
    transport: str
    port: int
    state: str
    application: str | None
    basis: str


def _port(value):
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,5}", value):
        value = int(value)
    return value if type(value) is int and 1 <= value <= 65535 else None


def _timestamp(value):
    try:
        if type(value) in (float, int) or isinstance(value, str) and re.fullmatch(r"[0-9]{1,12}(?:\.[0-9]+)?", value):
            return datetime.fromtimestamp(float(value), UTC)
        if isinstance(value, str) and len(value) <= 40:
            parsed = datetime.fromisoformat(value)
            if parsed.utcoffset() is not None:
                return parsed.astimezone(UTC)
    except (ValueError, OverflowError, OSError):
        pass
    return None


def nmap_document(data):
    text = data.decode("utf-8-sig").replace("<!DOCTYPE nmaprun>", "", 1)
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", text, re.IGNORECASE) or "\x00" in text:
        raise ValueError("Unsupported Nmap XML declaration.")
    root = ET.fromstring(text)
    if root.tag != "nmaprun" or sum(1 for _ in root.iter()) > 4 * MAX_ROWS:
        raise ValueError("Unsupported Nmap XML structure.")
    return root


def _nmap(data, target):
    root = nmap_document(data)
    for host in root.findall("host"):
        if not any(_matches(item.get("addr"), target) for item in host.findall("address")
                   if item.get("addrtype") in {"ipv4", "ipv6"}):
            continue
        stamp = _timestamp(host.get("endtime") or root.get("start"))
        yield None, stamp
        for node in host.findall("ports/port"):
            port = _port(node.get("portid"))
            transport = node.get("protocol")
            state_node = node.find("state")
            state = state_node.get("state") if state_node is not None else None
            if port and transport in TRANSPORTS and state in STATES:
                service = node.find("service")
                name = SERVICE_NAMES.get(service.get("name")) if service is not None else None
                basis = "service_probe_claim" if service is not None and service.get("method") == "probed" else "port_table_hint"
                yield Endpoint("target_service", transport, port, state, name, basis if name else "inventory_state"), stamp


def _json_lines(data):
    for index, line in enumerate(data.splitlines()):
        if index >= MAX_ROWS:
            raise ValueError("Too many evidence records.")
        if line.strip():
            item = json.loads(line.decode("utf-8"))
            if not isinstance(item, dict):
                raise ValueError("Expected one JSON object per line.")
            yield item


def _ek_fields(item):
    source = item.get("layers")
    if not isinstance(source, dict):
        return None
    return {
        name: source.get(name.replace(".", "_")) for name in (
            "frame.protocols", "frame.time_epoch", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
            "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport", "_ws.malformed",
        )
    }


def _one(layers, field):
    values = layers.get(field)
    return values[0] if isinstance(values, list) and len(values) == 1 and isinstance(values[0], str) else (
        values if isinstance(values, str) else None
    )


def _matches(value, target):
    if isinstance(value, str) and value == target:
        return True
    if isinstance(value, str) and ":" in target and ":" in value and "%" not in value:
        try:
            return ip_address(value) == ip_address(target)
        except ValueError:
            pass
    return False


def _traffic_rows(src, dst, sport, dport, transport, applications, stamp, target, *, flow, envelopes=()):
    matches = (_matches(src, target), _matches(dst, target))
    if matches == (False, False):
        return
    yield None, stamp
    if transport not in TRANSPORTS:
        return
    for side, port, match in zip(("originator", "responder"), (_port(sport), _port(dport)), matches):
        if not match or not port:
            continue
        if not flow:
            side = "packet_source" if side == "originator" else "packet_destination"
        if not applications:
            yield Endpoint(side, transport, port, "recorded_traffic", None, "transport_metadata"), stamp
        for app in applications:
            yield Endpoint(side, transport, port, "recorded_traffic", app, "decoder_label"), stamp
        for envelope in envelopes:
            yield Endpoint(side, transport, port, "recorded_traffic", envelope, "transport_envelope"), stamp



def _unique_json_fields(pairs):
    # Repeated keys can represent encapsulated headers in older Wireshark exports.
    result = {}
    for key, value in pairs:
        result[key] = None if key in result else value
    return result


def _packet_fields(layers):
    if "frame.protocols" in layers:
        return layers
    fields = {}
    for layer in ("frame", "ip", "ipv6", "tcp", "udp"):
        decoded = layers.get(layer)
        if isinstance(decoded, dict):
            fields.update((key, value) for key, value in decoded.items() if key.startswith(layer + "."))
    if "_ws.malformed" in layers:
        fields["_ws.malformed"] = True
    return fields

def _tshark(data, target):
    rows = json.loads(data, object_pairs_hook=_unique_json_fields) if data.lstrip().startswith(b"[") else _json_lines(data)
    if isinstance(rows, list) and not 1 <= len(rows) <= MAX_ROWS:
        raise ValueError("Invalid number of TShark records.")
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("Invalid TShark record.")
        if set(row) == {"index"}:
            continue
        flattened = isinstance(row.get("_source"), dict)
        layers = row["_source"].get("layers") if flattened else _ek_fields(row)
        if not isinstance(layers, dict):
            raise ValueError("Expected TShark field export.")
        layers = _packet_fields(layers) if flattened else layers
        stack = (_one(layers, "frame.protocols") or "").split(":")
        # Require one unambiguous IP header and one transport header before attributing a decode.
        if stack.count("ip") + stack.count("ipv6") != 1 or stack.count("tcp") + stack.count("udp") != 1:
            continue
        network = "ip" if "ip" in stack else "ipv6"
        transport = "tcp" if "tcp" in stack else "udp"
        src, dst = (_one(layers, f"{network}.{side}") for side in ("src", "dst"))
        if not src or not dst:
            continue
        usable = "_ws.malformed" not in stack and layers.get("_ws.malformed") is None
        apps = tuple(dict.fromkeys(DECODER_APPLICATIONS[item] for item in stack if item in DECODER_APPLICATIONS)) if usable else ()
        envelopes = tuple(name for name in ("tpkt", "cotp") if usable and name in stack)
        yield from _traffic_rows(src, dst, _one(layers, transport + ".srcport"),
                                 _one(layers, transport + ".dstport"), transport, apps,
                                 _timestamp(_one(layers, "frame.time_epoch")), target, flow=False, envelopes=envelopes)



def _zeek_rows(data):
    if not data.startswith(b"#separator "):
        yield from _json_lines(data)
        return
    names = ()
    path = None
    for index, line in enumerate(data.decode("utf-8").splitlines()):
        if index >= MAX_ROWS:
            raise ValueError("Too many Zeek records.")
        if index == 0 and line != r"#separator \x09":
            raise ValueError("Expected Zeek tab-separated conn.log.")
        if line.startswith("#path\t"):
            path = line.split("\t", 1)[1]
        elif line.startswith("#fields\t"):
            names = tuple(line.split("\t")[1:])
            if len(set(names)) != len(names):
                raise ValueError("Duplicate Zeek field names.")
        elif line and not line.startswith("#"):
            fields = line.split("\t")
            if path != "conn" or not names or len(fields) != len(names):
                raise ValueError("Expected Zeek tab-separated conn.log.")
            yield dict(zip(names, fields, strict=True))

def _zeek(data, target):
    for row in _zeek_rows(data):
        if not {"id.orig_h", "id.resp_h", "proto", "ts"} <= row.keys():
            raise ValueError("Expected Zeek connection fields.")
        services = row.get("service")
        apps = tuple(dict.fromkeys(DECODER_APPLICATIONS[name] for name in services.split(",") if name in DECODER_APPLICATIONS)
                     ) if isinstance(services, str) else ()
        transport = row["proto"] if isinstance(row["proto"], str) else None
        yield from _traffic_rows(row["id.orig_h"], row["id.resp_h"], row.get("id.orig_p"), row.get("id.resp_p"),
                                 transport, apps, _timestamp(row["ts"]), target, flow=True)


def _suricata(data, target):
    for row in _json_lines(data):
        event = row.get("event_type")
        if not isinstance(event, str):
            raise ValueError("Expected Suricata EVE JSON.")
        if event != "flow":
            continue
        value = row.get("app_proto")
        app = DECODER_APPLICATIONS.get(value) if isinstance(value, str) else None
        transport = row.get("proto")
        src, dst = row.get("src_ip"), row.get("dest_ip")
        flow = row.get("flow")
        start = _timestamp(flow.get("start")) if isinstance(flow, dict) else None
        end = _timestamp(flow.get("end")) if isinstance(flow, dict) else None
        if start is not None and end is not None and start > end:
            raise ValueError("Invalid Suricata flow time range.")
        if end is not None and (_matches(src, target) or _matches(dst, target)):
            yield None, end
        yield from _traffic_rows(src, dst, row.get("src_port"), row.get("dest_port"),
                                 transport.lower() if isinstance(transport, str) else None, (app,) if app else (),
                                 start or end or _timestamp(row.get("timestamp")), target, flow=True)


_LOADERS = dict(zip(FORMATS, (_nmap, _tshark, _zeek, _suricata), strict=True))


def load_inventory(specs: tuple[str, ...], target) -> dict:
    """Return sanitized, target-scoped rows and content provenance. Never execute a tool."""
    def files():
        for spec in specs:
            fmt, _, filename = spec.partition("=")
            simulated = fmt.startswith("synthetic:")
            fmt = fmt.removeprefix("synthetic:")
            origin = "simulated" if simulated else "imported"
            if fmt not in _LOADERS or not filename:
                raise ValueError("Use FORMAT=PATH with nmap, tshark, zeek or suricata.")
            yield fmt, origin, read_regular_file(Path(filename).expanduser(), MAX_BYTES), {}

    return project_inventory(files(), target)


def project_inventory(files, target, *, allow_unmatched=False, max_endpoints=MAX_ENDPOINTS):
    sources = []
    endpoints = {}
    seen = {}
    for fmt, origin, data, provenance in files:
        digest = sha256(data).hexdigest()
        key = fmt, provenance.get("input_sha256", digest)
        if key in seen:
            if (origin, provenance) != seen[key]:
                raise ValueError("Conflicting origin labels for the same inventory file.")
            continue
        seen[key] = (origin, provenance)
        source = f"inventory/{len(sources) + 1}"
        matched = False
        times = set()
        try:
            for endpoint, stamp in _LOADERS[fmt](data, str(target)):
                if endpoint is None:
                    matched = True
                    if stamp:
                        times.add(stamp)
                    continue
                if endpoint not in endpoints and len(endpoints) >= max_endpoints:
                    raise ValueError("Too many scoped inventory endpoints.")
                refs = endpoints.setdefault(endpoint, {})
                refs[source] = refs.get(source, 0) + 1
        except ET.ParseError as error:
            raise ValueError("Malformed Nmap XML.") from error
        sources.append({"reference": source, "format": fmt, "origin": origin, "sha256": key[1], "matched_target": matched,
                        "first_observed": min(times).isoformat() if times else None,
                        "last_observed": max(times).isoformat() if times else None, **provenance})
    if not allow_unmatched and not any(source["matched_target"] for source in sources):
        raise ValueError("Inventory evidence did not match the authorized target.")
    formats = {item["reference"]: item["format"] for item in sources}
    protocol_references = {}
    for endpoint, refs in endpoints.items():
        if endpoint.basis == "decoder_label":
            protocol_references.setdefault(endpoint.application, set()).update(refs)
    return {"sources": sources, "protocols": [
        {"application": application, "references": sorted(refs), "formats": sorted({formats[ref] for ref in refs})}
        for application, refs in sorted(protocol_references.items())
    ], "endpoints": [
        {"side": row.side, "transport": row.transport, "port": row.port, "state": row.state,
         "application": row.application, "basis": row.basis, "references": refs}
        for row, refs in endpoints.items()
    ]}
