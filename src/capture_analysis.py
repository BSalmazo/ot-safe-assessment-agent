"""Bounded offline classic-PCAP envelope and header analysis."""
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from ipaddress import ip_address
from pathlib import Path
import re
from struct import unpack

from .contracts import IPAddress
from .local_evidence import read_regular_file
from .modbus_evidence import basic_request, basic_response
from .target_models import Origin
from .stream_evidence import SegmentWindow, mqtt311_frame, ua_tcp_frame

MAX_CAPTURE_BYTES = 8 * 1024 * 1024
MAX_PACKETS = 4096
MAX_FLOWS = 128
MAX_PEERS = 128
MAX_PENDING_EXCHANGES = 128
MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}
HINTS = {102: "iso_on_tcp_or_s7", 502: "modbus_tcp", 4840: "opc_ua", 44818: "ethernet_ip"}
HTTP_REQUEST = re.compile(rb"(?:GET|HEAD|POST|OPTIONS|PUT|DELETE|PATCH) [!-~]{1,480} HTTP/1\.[01]")
HTTP_RESPONSE = re.compile(rb"HTTP/1\.[01] [1-5][0-9]{2}(?: [ -~]*)?")


class ServiceConfidence(StrEnum):
    HYPOTHESIS = "hypothesis"
    OBSERVED = "observed"
    VALIDATED = "independently_validated"
    UNSUPPORTED = "unsupported"


@dataclass(frozen=True)
class Flow:
    transport: str
    direction: str
    target_port: int
    peer_port: int
    peer_ref: str
    packets: int
    first_seen: str
    last_seen: str
    service: str | None
    confidence: ServiceConfidence
    provenance: str = "offline_pcap"
    structural_observations: tuple[str, ...] = ()
    observed_transport: str | None = None


@dataclass(frozen=True)
class CaptureAnalysis:
    link_type: str
    packets_read: int
    scoped_packets: int
    flows: tuple[Flow, ...]
    origin: Origin = Origin.IMPORTED
    unknown_identity: tuple[str, ...] = ("manufacturer", "model", "firmware")


def _ethernet(packet: bytes) -> tuple[int, bytes] | None:
    if len(packet) < 14:
        return None
    protocol = int.from_bytes(packet[12:14], "big")
    cursor = 14
    for _ in range(2):
        if protocol not in {0x8100, 0x88A8}:
            break
        if len(packet) < cursor + 4:
            return None
        protocol = int.from_bytes(packet[cursor + 2:cursor + 4], "big")
        cursor += 4
    return protocol, packet[cursor:]


def _ip(packet: bytes, link: int) -> tuple[IPAddress, IPAddress, int, bytes, bool] | None:
    if link == 1:
        ethernet = _ethernet(packet)
        if ethernet is None:
            return None
        ether_type, packet = ethernet
        if ether_type not in {0x0800, 0x86DD}:
            return None
        version = 4 if ether_type == 0x0800 else 6
        if not packet or packet[0] >> 4 != version:
            return None
    if not packet:
        return None
    version = packet[0] >> 4
    if version == 4 and len(packet) >= 20:
        offset = (packet[0] & 15) * 4
        size = int.from_bytes(packet[2:4], "big")
        flags = int.from_bytes(packet[6:8], "big")
        if not 20 <= offset <= size or flags & 0x3FFF:
            return None
        return ip_address(packet[12:16]), ip_address(packet[16:20]), packet[9], packet[offset:size], len(packet) >= size
    if version == 6 and len(packet) >= 40:
        size = int.from_bytes(packet[4:6], "big")
        return ip_address(packet[8:24]), ip_address(packet[24:40]), packet[6], packet[40:40 + size], len(packet) >= 40 + size
    return None


def _transport(protocol: int, data: bytes) -> tuple[str, int, int, bytes] | None:
    if protocol == 6 and len(data) >= 20:
        header = (data[12] >> 4) * 4
        if 20 <= header <= len(data):
            source, destination = unpack("!HH", data[:4])
            return "tcp", source, destination, data[header:]
    if protocol == 17 and len(data) >= 8:
        source, destination, size = unpack("!HHH", data[:6])
        if size >= 8:
            return "udp", source, destination, b""
    return None


def _classification(transport: str, port: int, body: bytes) -> tuple[str | None, ServiceConfidence]:
    # Only a complete TPKT containing a COTP Connection Confirm is recognized.
    # No application data, selectors or authentication bytes are retained.
    if (
        transport == "tcp" and len(body) >= 11 and body[:2] == b"\x03\x00"
        and int.from_bytes(body[2:4], "big") == len(body)
        and body[4] >= 6 and body[4] + 5 == len(body) and body[5] == 0xD0
    ):
        return "tpkt_cotp_connection_confirm", ServiceConfidence.OBSERVED
    name = HINTS.get(port) if transport == "tcp" else None
    return name, ServiceConfidence.HYPOTHESIS if name else ServiceConfidence.UNSUPPORTED


def analyze_capture(path: Path, target: IPAddress, *, synthetic: bool = False) -> CaptureAnalysis:
    """Parse metadata only; target and peer addresses are never exported."""
    return decode_capture(read_regular_file(path, MAX_CAPTURE_BYTES), target, synthetic=synthetic)


def _http_line(data, outgoing):
    line, delimiter, _ = data[:512].partition(b"\r\n")
    return bool(delimiter and (HTTP_RESPONSE if outgoing else HTTP_REQUEST).fullmatch(line))


def decode_capture(raw: bytes, target: IPAddress, *, synthetic: bool = False,
                   modbus_identity=None) -> CaptureAnalysis:
    if len(raw) < 24 or raw[:4] not in MAGIC:
        raise ValueError("invalid or unsupported classic PCAP")
    endian, units = MAGIC[raw[:4]]
    major, minor, _, _, snap, link = unpack(endian + "HHIIII", raw[4:24])
    if (major, minor) != (2, 4) or not 1 <= snap <= 262_144 or link not in {1, 101}:
        raise ValueError("unsupported PCAP version, snapshot length or link type")

    cursor, packets, scoped = 24, 0, 0
    peers, flows, pending, windows = {}, {}, {}, {}
    transport_requests, roles = {}, {}
    while cursor < len(raw):
        packets += 1
        if packets > MAX_PACKETS or cursor + 16 > len(raw):
            raise ValueError("capture record limit or truncated header")
        seconds, fraction, captured, original = unpack(endian + "IIII", raw[cursor:cursor + 16])
        cursor += 16
        if fraction >= units or captured > min(snap, original) or cursor + captured > len(raw):
            raise ValueError("invalid capture record")
        packet = _ip(raw[cursor:cursor + captured], link)
        cursor += captured
        if packet is None:
            continue
        source, destination, protocol, data, complete = packet
        if source != target and destination != target:
            continue
        segment = _transport(protocol, data)
        if segment is None:
            continue
        scoped += 1
        transport, source_port, destination_port, body = segment
        outgoing = source == target
        peer = destination if outgoing else source
        if peer not in peers:
            if len(peers) == MAX_PEERS:
                raise ValueError("capture peer limit")
            peers[peer] = f"peer-{len(peers) + 1}"
        target_port, peer_port = (source_port, destination_port) if outgoing else (destination_port, source_port)
        key = transport, "outbound" if outgoing else "inbound", target_port, peer_port, peers[peer]
        if key not in flows and len(flows) == MAX_FLOWS:
            raise ValueError("capture flow limit")
        timestamp = (datetime.fromtimestamp(seconds, UTC) + timedelta(
            microseconds=fraction if units == 1_000_000 else fraction // 1000,
        )).isoformat()
        service, confidence = _classification(transport, target_port, body if complete else b"")
        endpoint = transport, target_port, peer_port, peers[peer]
        captured_at = seconds * units + fraction
        if transport == "udp":
            if not outgoing:
                transport_requests[endpoint] = captured_at
            elif endpoint in transport_requests and 0 <= captured_at - transport_requests[endpoint] <= 5 * units:
                roles[endpoint] = "datagram_reply_pattern"
        if transport == "tcp":
            flags = data[13]
            if not outgoing and (flags & 0x16) == 0x02:
                transport_requests[endpoint] = (captured_at, int.from_bytes(data[4:8], "big"))
            elif outgoing and (flags & 0x16) == 0x12 and endpoint in transport_requests:
                request_at, sequence = transport_requests[endpoint]
                if 0 <= captured_at - request_at <= 5 * units and int.from_bytes(data[8:12], "big") == (sequence + 1) % (1 << 32):
                    roles[endpoint] = "syn_ack_observed"
            if flags & 0x06 or not complete:  # SYN/RST, or a truncated IP payload
                windows.pop(key, None)
                for pending_key in [item for item in pending if item[0] == endpoint]:
                    pending.pop(pending_key, None)
            if complete and body:
                previous_time, previous_packet, window = windows.get(key, (0, 0, SegmentWindow()))
                if not 0 <= captured_at - previous_time <= 3 * units or packets - previous_packet > 16:
                    window.clear()
                joined = window.append(int.from_bytes(data[4:8], "big"), body)
                windows[key] = (captured_at, packets, window)
                signal = ua_tcp_frame(joined)
                protocol = "opc_ua" if signal else "mqtt"
                signal = signal or mqtt311_frame(joined)
                request = basic_request(joined) if not outgoing else None
                response = basic_response(joined) if outgoing else None
                if joined and joined != body and not (signal or request or response):
                    signal = ua_tcp_frame(body)
                    protocol = "opc_ua" if signal else "mqtt"
                    signal = signal or mqtt311_frame(body)
                    request = basic_request(body) if not outgoing else None
                    response = basic_response(body) if outgoing else None
                if not (signal or request or response) and (_http_line(joined, outgoing) or _http_line(body, outgoing)):
                    protocol, signal = "http", "ack" if outgoing else "hello"
                if request or signal == "hello" and not outgoing:
                    token = ("modbus", request.transaction, request.unit) if request else (protocol,)
                    if len(pending) >= MAX_PENDING_EXCHANGES:
                        pending.pop(next(iter(pending)))
                    pending[(endpoint, token)] = (captured_at, packets)
                    windows.pop(key, None)
                elif response or signal == "ack" and outgoing:
                    token = ("modbus", response.transaction, response.unit) if response else (protocol,)
                    seen = pending.pop((endpoint, token), None)
                    if seen and 0 <= captured_at - seen[0] <= 5 * units and packets - seen[1] <= 64:
                        service = ("modbus_tcp_device_identification" if response else
                                   "opc_ua_tcp_hello_ack" if protocol == "opc_ua" else
                                   "http_request_response" if protocol == "http" else "mqtt311_connect_connack")
                        confidence = ServiceConfidence.OBSERVED
                        if response and modbus_identity is not None and source != destination:
                            modbus_identity(timestamp, target_port, response.objects)
                    windows.pop(key, None)
        count, start, end, hints, observed = flows.get(key, (0, timestamp, timestamp, set(), set()))
        if confidence is ServiceConfidence.OBSERVED:
            observed.add(service)
        elif service:
            hints.add(service)
        flows[key] = count + 1, min(start, timestamp), max(end, timestamp), hints, observed
    results = []
    for key, (count, start, end, hints, observed) in flows.items():
        if len(observed) > 1:
            service, confidence = "multiple_structural_observations", ServiceConfidence.OBSERVED
        elif observed:
            service, confidence = next(iter(observed)), ServiceConfidence.OBSERVED
        elif hints:
            service, confidence = next(iter(hints)), ServiceConfidence.HYPOTHESIS
        else:
            service, confidence = None, ServiceConfidence.UNSUPPORTED
        transport, _, target_port, peer_port, peer_ref = key
        results.append(Flow(*key, count, start, end, service, confidence,
                            structural_observations=tuple(sorted(observed)),
                            observed_transport=roles.get((transport, target_port, peer_port, peer_ref))))
    return CaptureAnalysis(
        "ethernet" if link == 1 else "raw_ip", packets, scoped,
        tuple(results),
        Origin.SIMULATED if synthetic else Origin.IMPORTED,
    )
