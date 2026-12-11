"""Target-bound Siemens metadata. No industrial transport or packet decoder."""
from dataclasses import dataclass
from datetime import datetime, UTC
from enum import StrEnum
from pathlib import Path
import re

from .contracts import Asset
from .target_evidence import read_evidence_json
from .target_models import DeviceEvidence, DeviceFamily, Origin

LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._+/-]{0,63}")
MLFB = re.compile(r"[A-Z0-9]{2,20}(?:-[A-Z0-9]{1,16}){0,4}")
VERSION = re.compile(r"[Vv]?([0-9]{1,4}(?:\.[0-9]{1,4}){1,3})")


class IdentityField(StrEnum):
    MANUFACTURER = "manufacturer"
    FAMILY = "product_family"
    PRODUCT_MODEL = "product_model"
    CPU_MODEL = "cpu_model"
    PRODUCT_CODE = "product_code"
    MLFB = "mlfb"
    HARDWARE_REVISION = "hardware_revision"
    FIRMWARE = "firmware_version"
    SOFTWARE = "software_version"
    DEVICE_NAME = "device_name"
    INTERFACES = "communication_interfaces"
    PROTOCOL = "protocol_family"
    VARIANT = "protocol_variant"
    PROTECTION = "protection_configuration"
    SIMULATOR = "simulator_variant"


class Family(StrEnum):
    S7_1200 = "siemens_s7_1200"
    S7_1500 = "siemens_s7_1500"
    PLCSIM = "siemens_plcsim"
    UNKNOWN = "unknown_siemens"
    OTHER = "other_siemens"


class Source(StrEnum):
    DECLARATION = "operator_declaration"
    DIAGNOSTIC = "normalized_diagnostic_export"
    CAPTURE = "sanitized_capture_metadata"
    SIMULATOR = "normalized_simulator_export"
    FIXTURE = "synthetic_fixture"
    OPC_UA_NODESET = "opc_ua_nodeset_export"


@dataclass(frozen=True)
class FieldObservation:
    field: IdentityField
    value: str | tuple[str, ...]
    source: Source
    origin: Origin
    observed_at: str | None
    evidence_ref: str

    @property
    def confidence(self) -> str:
        if self.origin is Origin.SIMULATED:
            return "simulated"
        return "declared" if self.source is Source.DECLARATION else "imported"


@dataclass(frozen=True)
class Identity:
    observations: tuple[FieldObservation, ...]

    def resolve(self, field: IdentityField) -> tuple[FieldObservation, ...]:
        return tuple(row for row in self.observations if row.field is field)

    def value(self, field: IdentityField) -> str | tuple[str, ...] | None:
        values = {row.value for row in self.resolve(field)}
        return next(iter(values)) if len(values) == 1 else None


def version_key(value: str) -> tuple[int, ...]:
    match = VERSION.fullmatch(value)
    if not match:
        raise ValueError("invalid numeric version")
    parts = tuple(map(int, match[1].split(".")))
    return parts + (0,) * (4 - len(parts))


def normalize_field(field: IdentityField, value: object) -> str | tuple[str, ...]:
    if field is IdentityField.INTERFACES:
        if not isinstance(value, list) or not 1 <= len(value) <= 16:
            raise ValueError("invalid communication interfaces")
        return tuple(sorted({str(normalize_field(IdentityField.DEVICE_NAME, item)) for item in value}))
    if not isinstance(value, str) or not LABEL.fullmatch(value):
        raise ValueError("invalid identity field")
    if field is IdentityField.MANUFACTURER and value.casefold() == "siemens":
        return "Siemens"
    if field is IdentityField.FAMILY:
        return Family(value)
    if field is IdentityField.MLFB:
        if not MLFB.fullmatch(value.upper()):
            raise ValueError("invalid MLFB")
        return value.upper()
    if field is IdentityField.FIRMWARE:
        version = version_key(value)
        # Compare equivalent forms such as V2.9 and 2.9.0.
        length = max(2, max((index + 1 for index, part in enumerate(version) if part), default=0))
        return ".".join(str(part) for part in version[:length])
    if field in {IdentityField.PROTOCOL, IdentityField.VARIANT}:
        return value.casefold()
    return value


def load_identity(path: Path, asset: Asset, index: int) -> tuple[FieldObservation, ...]:
    data = read_evidence_json(path)
    if (
        not isinstance(data, dict)
        or type(data.get("schema_version")) is not int or data["schema_version"] != 1
        or set(data) - {"schema_version", "target", "asset_id", "source", "origin", "observed_at", "fields"}
        or data.get("target") != str(asset.address)
        or data.get("asset_id") != asset.asset_id
    ):
        raise ValueError("invalid Siemens evidence binding or schema")
    source = Source(data["source"])
    origin = Origin(data["origin"])
    if source is Source.OPC_UA_NODESET:
        raise ValueError("NodeSet provenance requires the diagnostic adapter")
    if origin is Origin.LIVE or (source is Source.FIXTURE and origin is not Origin.SIMULATED):
        raise ValueError("invalid Siemens evidence provenance")
    if source is Source.DECLARATION and origin is not Origin.IMPORTED:
        raise ValueError("operator declarations must be imported")
    timestamp = data.get("observed_at")
    if timestamp is not None:
        if not isinstance(timestamp, str) or len(timestamp) > 40:
            raise ValueError("invalid observation time")
        parsed = datetime.fromisoformat(timestamp)
        if parsed.utcoffset() is None:
            raise ValueError("missing observation timezone")
        timestamp = parsed.astimezone(UTC).isoformat()
    raw = data["fields"]
    if not isinstance(raw, dict):
        raise ValueError("invalid Siemens field map")
    observations = []
    for key, value in raw.items():
        field = IdentityField(key)
        if value is not None:
            observations.append(FieldObservation(
                field, normalize_field(field, value), source, origin, timestamp, f"siemens/{index}",
            ))
    return tuple(observations)



def from_legacy(device: DeviceEvidence | None) -> tuple[FieldObservation, ...]:
    if device is None or device.family not in {DeviceFamily.S7_1200, DeviceFamily.S7_1500, DeviceFamily.PLCSIM}:
        return ()
    values = {
        IdentityField.FAMILY: device.family.value,
        IdentityField.MANUFACTURER: device.manufacturer,
        IdentityField.PRODUCT_MODEL: device.hardware_model,
        IdentityField.CPU_MODEL: device.cpu_model,
        IdentityField.HARDWARE_REVISION: device.hardware_revision,
        IdentityField.FIRMWARE: device.firmware,
        IdentityField.SOFTWARE: device.software_version,
        IdentityField.PROTECTION: device.protection_configuration,
        IdentityField.SIMULATOR: device.simulator_variant,
    }
    source = Source.FIXTURE if device.origin is Origin.SIMULATED else Source.DECLARATION
    observations = []
    for field, value in values.items():
        if value is None:
            continue
        try:
            normalized = normalize_field(field, value)
        except ValueError:
            # Keep accepted legacy values in the existing device view.
            continue
        observations.append(FieldObservation(field, normalized, source, device.origin, None, "device"))
    return tuple(observations)
