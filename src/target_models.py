"""Typed inputs and results for a single authorized target."""
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from .contracts import AssessmentRun, Profile


class Mode(StrEnum):
    QUICK = "quick"
    FULL = "full"
    PASSIVE = "passive"
    LAB = "lab"
    INTERACTIVE = "interactive"


ASSESSMENT_METHODS = (Mode.QUICK, Mode.FULL, Mode.PASSIVE, Mode.LAB)


class Origin(StrEnum):
    SIMULATED = "simulated"
    IMPORTED = "imported"
    LIVE = "live"


class PortState(StrEnum):
    OPEN = "open"
    REFUSED = "refused"
    FILTERED = "filtered"
    TIMED_OUT = "timed_out"
    UNREACHABLE = "unreachable"
    ERROR = "error"
    NOT_OBSERVED = "not_observed"


class DeviceFamily(StrEnum):
    S7_1200 = "siemens_s7_1200"
    S7_1500 = "siemens_s7_1500"
    PLCSIM = "siemens_plcsim"
    OTHER = "other_industrial"


class FollowUp(StrEnum):
    FIRMWARE_ADVISORIES = "firmware_advisories"
    CONFIGURATION_REVIEW = "configuration_review"


@dataclass(frozen=True)
class TargetRequest:
    target: str
    asset_id: str
    policy_path: Path | None
    ports: tuple[int, ...]
    profile: Profile
    mode: Mode = Mode.QUICK
    fixture: Path | None = None
    live: bool = False
    approved: bool = False
    checks: tuple[FollowUp, ...] = ()
    advisory_catalog: Path | None = None
    inline_policy: dict | None = None
    identity_evidence: Path | None = None
    siemens_evidence: tuple[Path, ...] = ()
    siemens_advisories: Path | None = None
    capture: Path | None = None
    capture_synthetic: bool = False
    diagnostic_export: Path | None = None
    industrial_evidence: tuple[Path, ...] = ()
    industrial_catalog: Path | None = None
    inventory: tuple[str, ...] = ()
    evidence_bundle: Path | None = None
    evidence_files: tuple[Path, ...] = ()
    evidence_simulated: bool = False
    engineering_reference: Path | None = None
    reuse_reviewed_evidence: bool = False
    managed_inventory: bool = False
    public_advisories: bool = False
    monitor_interface: str | None = None
    diagnostic_source: Path | None = None
    lab_discovery: bool = False
    correlate_local: bool = False


@dataclass(frozen=True)
class ServiceObservation:
    port: int
    state: PortState
    origin: Origin
    protocol_hint: str | None = None
    confidence: str = "observed"


@dataclass(frozen=True)
class DeviceEvidence:
    family: DeviceFamily | None
    firmware: str | None
    origin: Origin
    manufacturer: str | None = None
    hardware_model: str | None = None
    cpu_model: str | None = None
    hardware_revision: str | None = None
    software_version: str | None = None
    protection_configuration: str | None = None
    simulator_variant: str | None = None


class ResearchSource(StrEnum):
    LOCAL_CATALOG = "local_catalog"
    SIEMENS_PRODUCTCERT = "siemens_productcert"
    VENDOR_ADVISORY = "vendor_advisory"
    CVE_RECORD = "cve_record"
    PRODUCT_DOCUMENTATION = "product_documentation"


@dataclass(frozen=True)
class Advisory:
    advisory_id: str
    family: DeviceFamily
    firmware: str
    synthetic: bool
    source: ResearchSource = ResearchSource.LOCAL_CATALOG


@dataclass(frozen=True)
class Recommendation:
    code: str
    rationale: str
    prerequisites: tuple[str, ...]
    confidence: str
    availability: str = "manual"
    evidence_requirements: tuple[str, ...] = ()
    operator_approval: str | None = None
    expected_impact: str | None = None


@dataclass(frozen=True)
class TargetResult:
    run: AssessmentRun
    origin: Origin | None = None
    observations: tuple[ServiceObservation, ...] = ()
    device: DeviceEvidence | None = None
    advisories: tuple[str, ...] = ()
    recommendations: tuple[Recommendation, ...] = ()
    authorized: bool = False
    assessment_state: dict | None = None
    siemens: dict | None = None
    identification: dict | None = None
    industrial: dict | None = None
