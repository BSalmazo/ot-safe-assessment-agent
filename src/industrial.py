"""Vendor-neutral capability and evidence contracts. This module does no network I/O."""
from dataclasses import asdict, dataclass
from datetime import datetime
from enum import StrEnum
from ipaddress import ip_address
import re
from urllib.parse import urlsplit

from .target_evidence import read_evidence_json


class Protocol(StrEnum):
    S7 = "s7comm"
    S7_PLUS = "s7comm_plus"
    MODBUS = "modbus_tcp"
    OPC_UA = "opc_ua"
    PROFINET = "profinet"
    ENIP = "ethernet_ip_cip"
    MQTT = "mqtt"
    MQTTS = "mqtts"
    HTTP = "http"
    HTTPS = "https"
    BACNET = "bacnet_ip"
    DNP3 = "dnp3"
    IEC104 = "iec_60870_5_104"
    IEC61850 = "iec_61850"
    ETHERCAT = "ethercat"
    FINS = "omron_fins"
    MELSEC = "mitsubishi_melsec"
    UNKNOWN = "unknown"


class Validation(StrEnum):
    CATALOG = "catalog_only"
    OFFLINE = "offline_import"
    SIMULATOR = "loopback_simulator"


@dataclass(frozen=True)
class Capability:
    protocol: Protocol
    transport: str
    constraint: str
    offline: str = "Operator-recorded metadata"
    diagnostics: str = "No native decoder"
    simulator: str | None = None
    validation: Validation = Validation.CATALOG
    encryption: str = "Explicit evidence required"
    compatibility: str = "Device and firmware interoperability unverified"
    live_target: str = "No application operations"
    confidence: str = "Port hints never establish identity"
    analysis: str = "Review device claims, provenance and security evidence"


def _tcp(protocol, **options):
    return Capability(protocol, "TCP", "IP-routable transport; network access policy still applies", **options)


def _ethernet(protocol):
    return Capability(protocol, "Ethernet", "Local Layer 2 only for discovery; not reachable by IP routing")


REGISTRY = {
    item.protocol: item for item in (
        _tcp(Protocol.S7, offline="TPKT/COTP capture evidence and normalized identity",
             diagnostics="Normalized Siemens identity import", validation=Validation.OFFLINE),
        _tcp(Protocol.S7_PLUS, offline="Normalized Siemens evidence; no Plus decoder",
             validation=Validation.OFFLINE),
        _tcp(Protocol.MODBUS, offline="Matched complete basic Device Identification exchanges in classic PCAP",
             simulator="Built-in fixture and optional PyModbus loopback", validation=Validation.SIMULATOR,
             compatibility="Basic Device Identification only; no physical-device claim"),
        _tcp(Protocol.OPC_UA, offline="Normalized identity and security mode evidence",
             diagnostics="OPC UA DI NodeSet2 export and isolated asyncua diagnostic reads",
             simulator="Optional asyncua plain and SignAndEncrypt", validation=Validation.SIMULATOR,
             encryption="Imported security modes and separately recorded transport observations"),
        _ethernet(Protocol.PROFINET),
        Capability(Protocol.ENIP, "TCP/UDP", "Routed explicit messaging and separate local discovery constraints"),
        _tcp(Protocol.MQTT, simulator="Eclipse Mosquitto", validation=Validation.SIMULATOR,
             compatibility="External Mosquitto 2.x and MQTT 3.1.1 loopback fixture",
             encryption="Plain local MQTT CONNECT/CONNACK; no MQTTS inference"),
        _tcp(Protocol.MQTTS, encryption="TLS evidence required; no MQTTS simulator exercised"),
        _tcp(Protocol.HTTP, simulator="Python HTTP synthetic lab", validation=Validation.SIMULATOR,
             compatibility="CPython 3.11–3.13 and the local health fixture",
             encryption="Bounded plain HTTP response observed in lab"),
        _tcp(Protocol.HTTPS, simulator="Python HTTP with verified TLS", validation=Validation.SIMULATOR,
             compatibility="CPython 3.11–3.13 with OpenSSL and an isolated certificate",
             encryption="TLS version, cipher and peer certificate SHA-256 observed in lab"),
        Capability(Protocol.BACNET, "UDP", "IP broadcasts remain local unless explicitly routed by infrastructure"),
        Capability(Protocol.DNP3, "TCP or serial", "Serial requires local or dedicated gateway access"),
        _tcp(Protocol.IEC104),
        Capability(Protocol.IEC61850, "TCP and Ethernet", "MMS and Layer 2 GOOSE/SV have different reachability"),
        _ethernet(Protocol.ETHERCAT),
        Capability(Protocol.FINS, "TCP/UDP", "IP variants only; routing is deployment-dependent"),
        Capability(Protocol.MELSEC, "TCP/UDP", "Frame and transport vary by device family"),
        Capability(Protocol.UNKNOWN, "Unknown", "Unknown; no automatic protocol interaction"),
    )
}


class Field(StrEnum):
    MANUFACTURER = "manufacturer"
    PRODUCT_FAMILY = "product_family"
    CATEGORY = "device_category"
    HARDWARE = "hardware_model"
    REVISION = "hardware_revision"
    DEVICE_REVISION = "device_revision"
    ORDER_NUMBER = "order_number"
    PRODUCT_CODE = "product_code"
    INTERFACES = "communication_interfaces"
    FIRMWARE = "firmware"
    SOFTWARE = "software_version"
    PROTOCOL = "protocol_family"
    VARIANT = "protocol_variant"
    SECURITY = "security_configuration"
    ENCRYPTION = "encryption"
    TLS = "tls_version"
    CIPHER = "cipher"
    CERTIFICATE = "certificate_sha256"
    SUBJECT = "certificate_subject"
    ISSUER = "certificate_issuer"
    EXPIRY = "certificate_not_after"


class Source(StrEnum):
    IMPORTED = "imported"
    DECLARED = "declared"
    SIMULATED = "simulated"


@dataclass(frozen=True)
class Evidence:
    values: dict[Field, str]
    source: Source
    reference: str
    observed_at: str
    validation: str | None = None


@dataclass(frozen=True)
class Candidate:
    identifier: str
    applicability: str
    source: str
    published_at: str
    severity: str
    remediation: str


def capability_matrix():
    return [asdict(capability) for capability in REGISTRY.values()]


def _text(value, maximum=256):
    if (not isinstance(value, str) or not 1 <= len(value) <= maximum
            or not value.strip() or re.search(r"[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", value)):
        raise ValueError("Invalid industrial evidence text.")
    return value


def _instant(value):
    parsed = datetime.fromisoformat(_text(value, 40))
    if parsed.utcoffset() is None:
        raise ValueError("Evidence time must include a timezone.")
    return value


def fields(values):
    if not isinstance(values, dict) or not values:
        raise ValueError("Device evidence requires known field names.")
    result = {Field(name): _text(value) for name, value in values.items()}
    for key in (Field.PROTOCOL, Field.ENCRYPTION):
        if key in result:
            allowed = set(Protocol) if key is Field.PROTOCOL else {"encrypted", "unencrypted", "unknown"}
            if result[key] not in allowed:
                raise ValueError(f"Unknown value for {key}.")
    if Field.CERTIFICATE in result and not re.fullmatch(r"[a-fA-F0-9]{64}", result[Field.CERTIFICATE]):
        raise ValueError("Invalid certificate SHA-256.")
    if result.get(Field.ENCRYPTION) == "unencrypted" and any(
        key in result for key in (Field.CERTIFICATE, Field.TLS, Field.CIPHER)
    ):
        raise ValueError("Conflicting transport metadata in one evidence record.")
    return result


def import_evidence(path, target):
    document = read_evidence_json(path)
    if (not isinstance(document, dict) or set(document) != {"schema_version", "target", "records"}
            or type(document["schema_version"]) is not int or document["schema_version"] != 1
            or not isinstance(document["target"], str) or "%" in document["target"]
            or ip_address(document["target"]) != ip_address(target) or not isinstance(document["records"], list)
            or not 1 <= len(document["records"]) <= 16):
        raise ValueError("Invalid target-bound industrial evidence.")
    evidence = []
    required = {"fields", "source", "reference", "observed_at"}
    for item in document["records"]:
        if not isinstance(item, dict) or not required <= item.keys() or item.keys() - required - {"validation"}:
            raise ValueError("Invalid industrial evidence record.")
        source = Source(item["source"])
        validation = item.get("validation")
        if "validation" in item and (source is not Source.SIMULATED or validation != "loopback_diagnostic"):
            raise ValueError("Invalid simulator validation metadata.")
        evidence.append(Evidence(fields(item["fields"]), source, _text(item["reference"], 100),
                                 _instant(item["observed_at"]), validation))
    return tuple(evidence)


def summarize(evidence):
    result = {}
    for field in Field:
        items = []
        seen = set()
        for row in evidence:
            value = row.values.get(field)
            key = (value, row.source, row.reference, row.observed_at, row.validation)
            if value is None or value == "unknown" or key in seen:
                continue
            seen.add(key)
            items.append({"value": value, "source": row.source, "reference": row.reference,
                          "observed_at": row.observed_at, "confidence": row.source,
                          **({"validation": row.validation} if row.validation else {})})
        values = {item["value"] for item in items}
        state = "unknown" if not values else "conflicting" if len(values) > 1 else "recorded"
        result[field] = {"value": next(iter(values)) if len(values) == 1 else None, "status": state,
                         "observations": items}
    return result


_VERSION = re.compile(r"[vV]?([0-9]{1,6}(?:\.[0-9]{1,6}){0,3})")
ADVISORY_HOSTS = frozenset({
    "support.industry.siemens.com", "cert-portal.siemens.com", "www.se.com",
    "www.rockwellautomation.com", "www.cisa.gov", "nvd.nist.gov", "www.cve.org",
    "www.ia.omron.com", "www.mitsubishielectric.com", "library.e.abb.com",
})


def _version(value):
    match = _VERSION.fullmatch(value or "")
    if not match:
        raise ValueError("Firmware range requires numeric dotted versions.")
    parts = tuple(map(int, match[1].split(".")))
    return parts + (0,) * (4 - len(parts))


def advisory_candidates(path, identity):
    rows = read_evidence_json(path)
    if not isinstance(rows, list) or len(rows) > 200:
        raise ValueError("Invalid local advisory catalog.")
    candidates = []
    for row in rows:
        expected = {"id", "manufacturer", "product_family", "from", "before", "source", "published_at",
                    "severity", "remediation"}
        if not isinstance(row, dict) or set(row) != expected:
            raise ValueError("Invalid normalized advisory.")
        source = urlsplit(_text(row["source"]))
        if source.scheme != "https" or source.netloc not in ADVISORY_HOSTS:
            raise ValueError("Unknown advisory provenance.")
        lower, upper = _version(row["from"]), _version(row["before"])
        if lower >= upper:
            raise ValueError("Invalid advisory firmware interval.")
        candidate = Candidate(_text(row["id"], 80), "unverified_version", row["source"], _instant(row["published_at"]),
                              _text(row["severity"], 20), _text(row["remediation"], 500))
        expected_vendor = _text(row["manufacturer"]).casefold()
        expected_family = _text(row["product_family"]).casefold()
        vendor = identity[Field.MANUFACTURER]["value"]
        family = identity[Field.PRODUCT_FAMILY]["value"]
        if not vendor or not family or vendor.casefold() != expected_vendor or family.casefold() != expected_family:
            continue
        try:
            firmware = _version(identity[Field.FIRMWARE]["value"])
        except ValueError:
            candidates.append(candidate)
        else:
            if lower <= firmware < upper:
                candidates.append(Candidate(candidate.identifier, "potentially_applicable", candidate.source,
                                            candidate.published_at, candidate.severity, candidate.remediation))
    return candidates
