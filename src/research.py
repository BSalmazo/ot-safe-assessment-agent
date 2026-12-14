"""Offline advisory correlation from a local catalog. No network access."""
from pathlib import Path
import re

from .target_evidence import FIRMWARE, read_evidence_json
from .target_models import Advisory, DeviceEvidence, DeviceFamily, Origin, ResearchSource

ADVISORY_ID = re.compile(r"(?:CVE-[0-9]{4}-[0-9]{4,10}|LAB-[0-9]{4})")
SYNTHETIC_ADVISORIES = (
    Advisory("LAB-0001", DeviceFamily.S7_1200, "4.4.0", True),
    Advisory("LAB-0002", DeviceFamily.S7_1500, "2.9.4", True),
    Advisory("LAB-0003", DeviceFamily.PLCSIM, "5.0.0", True),
)


def load_advisories(path: Path | None) -> tuple[Advisory, ...]:
    if path is None:
        return SYNTHETIC_ADVISORIES
    rows = read_evidence_json(path)
    if not isinstance(rows, list) or len(rows) > 512:
        raise ValueError("invalid advisory catalog")
    advisories = []
    for row in rows:
        advisory_id, firmware = row["id"], row["firmware"]
        if not ADVISORY_ID.fullmatch(advisory_id) or not FIRMWARE.fullmatch(firmware):
            raise ValueError("invalid advisory")
        advisories.append(Advisory(advisory_id, DeviceFamily(row["family"]), firmware, advisory_id.startswith("LAB-"), ResearchSource(row.get("source", "local_catalog"))))
    return tuple(advisories)


def correlate(device: DeviceEvidence | None, catalog: tuple[Advisory, ...]) -> tuple[str, ...]:
    if device is None or device.firmware is None:
        return ()
    return tuple(sorted({
        advisory.advisory_id for advisory in catalog
        if advisory.family is device.family and advisory.firmware == device.firmware
        and advisory.synthetic == (device.origin is Origin.SIMULATED)
    }))


def candidate_sources(
    device: DeviceEvidence | None, catalog: tuple[Advisory, ...], advisory_id: str,
) -> list[str]:
    return sorted({
        entry.source.value if not entry.synthetic else "synthetic_catalog"
        for entry in catalog if entry.advisory_id == advisory_id and device is not None
        and entry.family is device.family and entry.firmware == device.firmware
        and entry.synthetic == (device.origin is Origin.SIMULATED)
    })
