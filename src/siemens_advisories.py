"""Local Siemens advisory records and conservative exact-identity applicability."""
from dataclasses import dataclass
from datetime import date
from enum import StrEnum
from pathlib import Path
import re
from urllib.parse import urlsplit

from .siemens_identity import Family, Identity, IdentityField, LABEL, MLFB, version_key
from .target_evidence import read_evidence_json
from .target_models import Origin

CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,10}")
IDENTIFIER = re.compile(r"(?:SSA-[0-9]{6}|CVE-[0-9]{4}-[0-9]{4,10}|LAB-S7-[0-9]{4})")
OFFICIAL_HOSTS = frozenset({
    "cert-portal.siemens.com", "support.industry.siemens.com", "www.siemens.com",
    "www.cve.org", "cve.org", "nvd.nist.gov",
})


class Applicability(StrEnum):
    CANDIDATE = "candidate"
    INDETERMINATE = "indeterminate"
    EXCLUDED = "excluded"


@dataclass(frozen=True)
class Advisory:
    identifier: str
    vendor: str
    family: Family
    models: tuple[str, ...]
    mlfbs: tuple[str, ...]
    revisions: tuple[str, ...]
    # Minimum inclusive, maximum exclusive.
    minimum: str
    maximum: str
    cves: tuple[str, ...]
    severity: str
    remediation: str
    source_reference: str | None
    published: str
    revised: str
    synthetic: bool


@dataclass(frozen=True)
class Candidate:
    advisory: Advisory
    disposition: Applicability
    reasons: tuple[str, ...]
    confirmed_applicability: bool = False


def _labels(raw: object, pattern: re.Pattern) -> tuple[str, ...]:
    if not isinstance(raw, list) or len(raw) > 64 or any(
        not isinstance(value, str) or not pattern.fullmatch(value) for value in raw
    ):
        raise ValueError("invalid advisory list")
    return tuple(dict.fromkeys(raw))


def _reference(value: str | None, synthetic: bool) -> str | None:
    if synthetic and value is None:
        return None
    if not isinstance(value, str) or len(value) > 256 or any(ord(char) <= 32 for char in value):
        raise ValueError("invalid source reference")
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https" or parsed.netloc not in OFFICIAL_HOSTS or parsed.query
        or parsed.fragment or not parsed.path or "\\" in value
    ):
        raise ValueError("unsupported source reference")
    return value


def load_catalog(path: Path) -> tuple[Advisory, ...]:
    raw = read_evidence_json(path)
    if not isinstance(raw, list) or len(raw) > 128:
        raise ValueError("invalid Siemens advisory catalog")
    records, seen = [], set()
    allowed = {
        "id", "vendor", "family", "models", "mlfbs", "hardware_revisions", "firmware_min",
        "firmware_before", "cves", "severity", "remediation", "source_reference",
        "published", "revised", "synthetic",
    }
    for row in raw:
        if not isinstance(row, dict) or set(row) - allowed:
            raise ValueError("invalid Siemens advisory record")
        identifier = row["id"]
        synthetic = row.get("synthetic", False)
        if (
            not isinstance(identifier, str) or not IDENTIFIER.fullmatch(identifier)
            or identifier in seen or row.get("vendor") != "Siemens"
            or type(synthetic) is not bool or identifier.startswith("LAB-S7-") != synthetic
        ):
            raise ValueError("invalid advisory identity")
        seen.add(identifier)
        models = _labels(row.get("models", []), LABEL)
        mlfbs = _labels(row.get("mlfbs", []), MLFB)
        revisions = _labels(row.get("hardware_revisions", []), LABEL)
        if not (models or mlfbs):
            raise ValueError("advisory requires model or MLFB constraints")
        minimum, maximum = row["firmware_min"], row["firmware_before"]
        if version_key(minimum) >= version_key(maximum):
            raise ValueError("invalid firmware interval")
        published, revised = date.fromisoformat(row["published"]), date.fromisoformat(row["revised"])
        severity = row["severity"]
        remediation = row["remediation"]
        if (
            published > revised or severity not in {"low", "medium", "high", "critical", "unknown"}
            or not isinstance(remediation, str)
            or not 1 <= len(remediation.strip()) <= 500
            or any(ord(char) < 32 or ord(char) == 127 for char in remediation)
        ):
            raise ValueError("invalid advisory metadata")
        records.append(Advisory(
            identifier, "Siemens", Family(row["family"]), models, mlfbs, revisions, minimum, maximum,
            _labels(row.get("cves", []), CVE), severity, remediation,
            _reference(row.get("source_reference"), synthetic), published.isoformat(), revised.isoformat(), synthetic,
        ))
    return tuple(records)


def evaluate(identity: Identity, advisory: Advisory) -> Candidate:
    constraints = [
        (IdentityField.FAMILY, (advisory.family,)),
        (IdentityField.PRODUCT_MODEL, advisory.models),
        (IdentityField.MLFB, advisory.mlfbs),
        (IdentityField.HARDWARE_REVISION, advisory.revisions),
        (IdentityField.FIRMWARE, ()),
    ]
    if identity.resolve(IdentityField.MANUFACTURER):
        constraints.append((IdentityField.MANUFACTURER, (advisory.vendor,)))
    uncertainty, excluded = [], []
    for field, allowed in constraints:
        if not allowed and field is not IdentityField.FIRMWARE:
            continue
        rows = identity.resolve(field)
        if len({row.value for row in rows}) > 1:
            uncertainty.append(f"conflicting_{field}")
            continue
        eligible = {row.value for row in rows if (row.origin is Origin.SIMULATED) == advisory.synthetic}
        if not eligible:
            uncertainty.append(f"missing_eligible_{field}")
            continue
        value = next(iter(eligible))
        if field is IdentityField.FIRMWARE:
            assert isinstance(value, str)
            if not version_key(advisory.minimum) <= version_key(value) < version_key(advisory.maximum):
                excluded.append("outside_firmware_range")
        elif value not in allowed:
            excluded.append(f"outside_{field}_scope")
    if excluded:
        return Candidate(advisory, Applicability.EXCLUDED, tuple(excluded + uncertainty))
    if uncertainty:
        return Candidate(advisory, Applicability.INDETERMINATE, tuple(uncertainty))
    return Candidate(advisory, Applicability.CANDIDATE, ("declared_evidence_matches_all_record_constraints",))
