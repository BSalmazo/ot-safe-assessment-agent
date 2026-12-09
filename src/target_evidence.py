"""Normalize declared evidence and produce deterministic defensive follow-ups."""
import json
from pathlib import Path
from dataclasses import fields
import re

from .contracts import Asset
from .target_models import (
    DeviceEvidence, DeviceFamily, FollowUp, Origin, PortState, Recommendation, ServiceObservation,
)

PROTOCOL_HINTS = {102: "iso_on_tcp_or_s7", 502: "modbus_tcp", 4840: "opc_ua", 44818: "ethernet_ip"}
FIRMWARE = re.compile(r"[0-9]{1,4}(?:\.[0-9]{1,4}){1,3}")
DEVICE_LABEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._+/-]{0,63}")
def read_evidence_json(path: Path) -> object:
    # Bound local inputs too, including data loaded through a UI adapter.
    with path.open("rb") as stream:
        raw = stream.read(262_145)
    if len(raw) > 262_144:
        raise ValueError("input too large")
    return json.loads(raw)


def load_fixture(path: Path, asset: Asset) -> tuple[Origin, dict[int, PortState], DeviceEvidence | None]:
    fixture = read_evidence_json(path)
    if (
        not isinstance(fixture, dict)
        or fixture.get("target") != str(asset.address)
        or fixture.get("asset_id") != asset.asset_id
    ):
        raise ValueError("invalid fixture identity")
    origin = Origin(fixture["origin"])
    if origin is Origin.LIVE:
        raise ValueError("fixtures cannot claim live observation")
    services = fixture.get("services", [])
    if not isinstance(services, list) or len(services) > 32:
        raise ValueError("invalid services")
    ports = {}
    for row in services:
        port = row["port"]
        if type(port) is not int or not 1 <= port <= 65535 or port in ports:
            raise ValueError("invalid port")
        ports[port] = PortState(row["state"])
    device = None
    if "device" in fixture:
        raw = fixture["device"]
        firmware = raw.get("firmware")
        if firmware is not None and (not isinstance(firmware, str) or not FIRMWARE.fullmatch(firmware)):
            raise ValueError("invalid firmware")
        optional = {item.name for item in fields(DeviceEvidence)} - {"family", "firmware", "origin"}
        if set(raw) - (optional | {"family", "firmware"}):
            raise ValueError("unknown device metadata")
        metadata = {key: raw[key] for key in optional if key in raw}
        if any(value is not None and (not isinstance(value, str) or not DEVICE_LABEL.fullmatch(value))
               for value in metadata.values()):
            raise ValueError("invalid device metadata")
        family = DeviceFamily(raw["family"]) if raw.get("family") is not None else None
        device = DeviceEvidence(family, firmware, origin, **metadata)
    return origin, ports, device


def normalize(port: int, state: PortState, origin: Origin) -> ServiceObservation:
    hint = PROTOCOL_HINTS.get(port) if state is PortState.OPEN else None
    return ServiceObservation(port, state, origin, hint, "observed" if origin is Origin.LIVE else "declared")


def recommend(observations: tuple[ServiceObservation, ...], device: DeviceEvidence | None,
              advisories: tuple[str, ...], checks: tuple[FollowUp, ...]) -> tuple[Recommendation, ...]:
    followups = []
    if any(row.protocol_hint for row in observations) and device is None:
        followups.append(Recommendation(
            "verify_identity", "Conventional port mappings suggest a protocol but do not identify the equipment.",
            ("authorized device inventory or engineering project export",), "hypothesis",
        ))
    if device is None or device.firmware is None:
        followups.append(Recommendation(
            "verify_firmware", "Firmware is needed for an advisory comparison.",
            ("operator-confirmed device identity and firmware version",), "missing_information",
        ))
    if FollowUp.FIRMWARE_ADVISORIES in checks:
        if advisories:
            followups.append(Recommendation(
                "review_candidate_advisories", "The declared family and firmware match local catalog entries.",
                ("manufacturer advisory", "verified hardware revision", "verified firmware and applicability"),
                "hypothesis",
            ))
        else:
            followups.append(Recommendation(
                "check_advisory_coverage", "The local catalog has no exact match or identification evidence is missing.",
                ("maintained advisory catalog and verified inventory",), "missing_information",
            ))
    if FollowUp.CONFIGURATION_REVIEW in checks:
        followups.append(Recommendation(
            "review_configuration", "Review management access, segmentation and exposed services offline.",
            ("approved configuration export or engineering project",), "defensive_recommendation",
        ))
    if any(row.state in {PortState.TIMED_OUT, PortState.UNREACHABLE, PortState.ERROR,
                         PortState.NOT_OBSERVED} for row in observations):
        followups.append(Recommendation(
            "review_observation_gaps", "Some ports lack a conclusive observation in this run.",
            ("check authorized scope, input coverage and lab connectivity",), "missing_information",
        ))
    return tuple(followups)
