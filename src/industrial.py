"""Vendor-neutral capability and evidence contracts. This module does no network I/O."""
from dataclasses import asdict, dataclass
from datetime import datetime
from enum import StrEnum
from ipaddress import ip_address
import re
from urllib.parse import urlsplit

from .target_evidence import read_evidence_json
from .siemens_identity import IdentityField
from .target_models import Origin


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
             diagnostics="Normalized Siemens identity import and classic SZL in the isolated lab",
             simulator="Optional Python-Snap7 classic S7", validation=Validation.SIMULATOR,
             compatibility="Classic synthetic CPU/module diagnostics; no S7 Plus or PLCSIM validation"),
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
    CPU_MODEL = "cpu_model"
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
    observed_at: str | None
    validation: str | None = None


@dataclass(frozen=True)
class Candidate:
    identifier: str
    applicability: str
    source: str
    published_at: str
    severity: str
    remediation: str
    identity_fields: tuple[Field, ...] = ()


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
    return decode_evidence(read_evidence_json(path), target)


def decode_evidence(document, target):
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



_DIAGNOSTIC_FIELDS = {
    IdentityField.MANUFACTURER: Field.MANUFACTURER,
    IdentityField.PRODUCT_MODEL: Field.HARDWARE,
    IdentityField.HARDWARE_REVISION: Field.REVISION,
    IdentityField.SOFTWARE: Field.SOFTWARE,
    IdentityField.PRODUCT_CODE: Field.PRODUCT_CODE,
}


def from_diagnostics(rows):
    return tuple(
        Evidence({_DIAGNOSTIC_FIELDS[row.field]: row.value},
                 Source.SIMULATED if row.origin is Origin.SIMULATED else Source.IMPORTED,
                 row.evidence_ref, row.observed_at)
        for row in rows if row.field in _DIAGNOSTIC_FIELDS
    )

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
        if not isinstance(row, dict) or not expected <= row.keys() or row.keys() - expected - {"selectors"}:
            raise ValueError("Invalid normalized advisory.")
        source = urlsplit(_text(row["source"]))
        if source.scheme != "https" or source.netloc not in ADVISORY_HOSTS:
            raise ValueError("Unknown advisory provenance.")
        lower, upper = _version(row["from"]), _version(row["before"])
        if lower >= upper:
            raise ValueError("Invalid advisory firmware interval.")
        identifier = _text(row["id"], 80)
        published_at = _instant(row["published_at"])
        severity = _text(row["severity"], 20)
        remediation = _text(row["remediation"], 500)
        selectors = row.get("selectors", {})
        allowed = {Field.HARDWARE, Field.CPU_MODEL, Field.REVISION, Field.ORDER_NUMBER, Field.PRODUCT_CODE}
        if not isinstance(selectors, dict) or selectors.keys() - allowed:
            raise ValueError("Unsupported advisory identity selectors.")
        required = {Field.MANUFACTURER: _text(row["manufacturer"]),
                    Field.PRODUCT_FAMILY: _text(row["product_family"])}
        extra = {Field(key): _text(value) for key, value in selectors.items()}
        if any(not identity[field]["value"] or identity[field]["value"].casefold() != expected_value.casefold()
               for field, expected_value in required.items()):
            continue
        required.update(extra)
        if any(identity[field]["value"] and identity[field]["value"].casefold() != expected_value.casefold()
               for field, expected_value in required.items()):
            continue
        # Simulated identity can exercise a rule only with a complete simulated profile.
        keys = (*required, Field.FIRMWARE)
        provenance = [{item["source"] == Source.SIMULATED for item in identity[field]["observations"]
                       if item.get("freshness", "recent") == "recent"}
                      for field in keys]
        try:
            firmware = _version(identity[Field.FIRMWARE]["value"])
        except ValueError:
            firmware = None
        if firmware is not None and not lower <= firmware < upper:
            continue
        if any(identity[field]["value"] is None for field in required):
            disposition = "unverified_identity"
        elif firmware is None or not set.intersection(*provenance):
            disposition = "unverified_version"
        else:
            disposition = "potentially_applicable"
        candidates.append(Candidate(identifier, disposition, row["source"], published_at, severity, remediation, keys))
    return candidates
