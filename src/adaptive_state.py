"""Evidence state and deterministic operator explanations. No operation authority."""
from dataclasses import asdict, dataclass
from enum import StrEnum

from .target_models import DeviceEvidence, FollowUp, Origin, PortState, ServiceObservation


class Knowledge(StrEnum):
    UNKNOWN = "unknown"
    SUSPECTED = "suspected"
    OBSERVED = "observed"
    DECLARED = "declared"
    CONFIRMED = "confirmed"


@dataclass(frozen=True)
class Fact:
    field: str
    value: str | None
    confidence: Knowledge
    source: str | None
    evidence_ref: str | None = None


@dataclass(frozen=True)
class CheckProposal:
    capability: FollowUp
    rationale: str
    prerequisites: tuple[str, ...]
    operational_risk: str = "offline_only"


CHECKS = (
    CheckProposal(FollowUp.FIRMWARE_ADVISORIES, "Compare reported firmware against local advisory data.",
                  ("device family", "firmware version", "applicability review")),
    CheckProposal(FollowUp.CONFIGURATION_REVIEW, "Review defensive configuration outside the device.",
                  ("authorized configuration export or engineering project",)),
)
IDENTITY_FIELDS = {
    "manufacturer": "manufacturer", "device_family": "family", "hardware_model": "hardware_model",
    "cpu_model": "cpu_model", "hardware_revision": "hardware_revision", "firmware_version": "firmware",
    "software_version": "software_version", "protection_configuration": "protection_configuration",
    "simulator_variant": "simulator_variant",
}
UNKNOWN_FIELDS = ("service_identity", "protocol_identity", "management_interfaces", "security_configuration",
                  "vendor_documentation")
UNAVAILABLE = ("active_ot_identification", "application_protocol_checks", "online_research", "web_ui")


def snapshot(
    observations: tuple[ServiceObservation, ...] = (), device: DeviceEvidence | None = None,
    *, selected: tuple[FollowUp, ...] = (), completed: tuple[FollowUp, ...] = (),
    blocked: tuple[FollowUp, ...] = (), rejected: tuple[FollowUp, ...] = (), stop_reason: str | None = None,
    advisories: tuple[str, ...] = (),
) -> dict:
    facts = []
    for row in observations:
        if row.state is PortState.NOT_OBSERVED:
            continue
        reference = f"tcp/{row.port}"
        confidence = Knowledge.DECLARED
        if row.origin is Origin.LIVE:
            confidence = Knowledge.CONFIRMED if row.state in {PortState.OPEN, PortState.REFUSED} else Knowledge.OBSERVED
        facts.append(Fact("tcp_observation", row.state, confidence, row.origin, reference))
        if row.protocol_hint:
            facts.append(Fact("protocol_hint", row.protocol_hint, Knowledge.SUSPECTED, row.origin, reference))
    for label, attribute in IDENTITY_FIELDS.items():
        value = getattr(device, attribute) if device else None
        facts.append(Fact(label, value, Knowledge.DECLARED if value else Knowledge.UNKNOWN,
                          device.origin if value else None, "device" if value else None))
    facts.extend(Fact(label, None, Knowledge.UNKNOWN, None) for label in UNKNOWN_FIELDS)
    facts.extend(Fact("advisory_candidate", item, Knowledge.SUSPECTED, "offline_catalog") for item in advisories)
    return {
        "facts": [asdict(item) for item in facts],
        "missing_information": [item.field for item in facts if item.confidence is Knowledge.UNKNOWN],
        "applicable_checks": [asdict(check) for check in CHECKS],
        "completed_checks": completed,
        "blocked_checks": blocked,
        "operator_decisions": [{"capability": check, "decision": "approved"} for check in selected]
                              + [{"capability": check, "decision": "rejected"} for check in rejected],
        "unavailable_capabilities": UNAVAILABLE,
        "stop_reason": stop_reason,
    }



_INDUSTRIAL_STATE_FIELDS = {
    "product_family": "device_family", "firmware": "firmware_version",
}
_SIEMENS_STATE_FIELDS = {
    "product_family": "device_family", "product_model": "hardware_model",
}


def with_evidence(state: dict, *, identification=None, industrial=None, siemens=None) -> dict:
    """Attach structured evidence while keeping legacy fact indices stable for saved citations."""
    missing = set(state["missing_information"])
    conflicts = set()
    for key, evidence, names in (
        ("industrial", industrial, _INDUSTRIAL_STATE_FIELDS), ("siemens", siemens, _SIEMENS_STATE_FIELDS),
    ):
        if evidence is None:
            continue
        state[key] = evidence
        for field, info in evidence["fields"].items():
            label = names.get(field, field)
            if info.get("status") == "conflicting":
                conflicts.add(label)
            if info.get("value") is not None or info.get("status") == "conflicting":
                missing.discard(label)
    state["missing_information"] = [field for field in state["missing_information"] if field in missing]
    if conflicts:
        state["conflicting_information"] = sorted(conflicts)
    if identification is not None:
        state["identification"] = identification
    return state

class Question(StrEnum):
    IDENTITY = "identity"
    PROTOCOL = "protocol"
    ADVISORIES = "advisories"
    NEXT_STEPS = "next_steps"


def explain(state: dict, question: Question) -> str:
    """Answer registered explanation requests without an AI provider or side effects."""
    industrial = state.get("industrial") or {}
    if question is Question.IDENTITY:
        if industrial:
            fields = industrial["fields"]
            primary = ("manufacturer", "product_family", "hardware_model", "cpu_model", "product_code", "firmware", "device_revision")
            recorded = [f"{name.replace('_', ' ')}: {fields[name]['value']}" for name in primary
                        if fields.get(name, {}).get("status") == "recorded"]
            unknown = [name.replace("_", " ") for name in primary
                       if fields.get(name, {}).get("status", "unknown") == "unknown"]
            conflicts = [name.replace("_", " ") for name, info in fields.items() if info["status"] == "conflicting"]
            message = "Recorded industrial identity: " + ("; ".join(recorded) if recorded else "none") + "."
            if conflicts:
                message += " Conflicting sources: " + ", ".join(conflicts) + "."
            if unknown:
                message += " Unknown: " + ", ".join(unknown) + "."
            return message + " Physical-device identity requires independent verification."
        siemens = state.get("siemens")
        if siemens is not None:
            if siemens["identity_status"] == "conflicting":
                return "Siemens identity contains conflicting sources. Resolve the conflicting fields before confirming identity."
            if siemens["identity_status"] == "unverified":
                return "Siemens identity fields are declared, imported or simulated. Independent device identity validation is unavailable."
        declared = [item["field"] for item in state["facts"]
                    if item["evidence_ref"] == "device" and item["confidence"] == Knowledge.DECLARED]
        return ("Declared identity fields: " + ", ".join(declared) if declared else "No identity has been established.") + (
            " Independent device identity validation is unavailable."
        )
    if question is Question.PROTOCOL:
        inventory = (state.get("identification") or {}).get("inventory") or {}
        endpoints = inventory.get("endpoints") or ()
        decoded = [f"{row['application']} ({', '.join(row['formats'])})"
                   for row in inventory.get("protocols", ())]
        capture = (state.get("identification") or {}).get("capture") or {}
        events = sorted({item.replace("_", " ") for row in capture.get("flows", ())
                         for item in row.get("structural_observations", ())})
        claims = sorted({row["application"] for row in endpoints if row["basis"] == "service_probe_claim"})
        if inventory:
            summary = "Imported decoder labels: " + (", ".join(decoded) if decoded else "none") + "."
            if claims:
                summary += " Inventory probe claims: " + ", ".join(claims) + "."
            summary += " Port-table associations are hypotheses. Review each imported source before relying on its classification."
            if events:
                summary += " Local capture structures: " + ", ".join(events) + "."
            if not industrial:
                return summary
        else:
            summary = ""
        if industrial:
            protection = industrial["fields"]["encryption"]
            value = protection["value"] or protection["status"]
            protocol = industrial["fields"].get("protocol_family", {}).get("value")
            summary += f" Recorded protocol: {protocol.replace('_', ' ') if protocol else 'unknown'}. "
            security = industrial["fields"].get("security_configuration", {}).get("value")
            summary += f"Recorded encryption status: {value}."
            if security:
                summary += f" Recorded security configuration: {security}."
            return summary.strip() + " Review the cited provenance."
        if events:
            return ("The supplied capture contains structural observations: "
                    + ", ".join(events)
                    + ". Capture evidence does not establish physical-device identity.")
        return "Protocol hints are hypotheses based on conventional TCP ports. A handshake cannot establish the protocol."
    if question is Question.ADVISORIES:
        candidates = industrial.get("advisory_candidates", ())
        if candidates:
            return " ".join(
                f"{item['identifier']} is an unverified applicability candidate. {item['remediation']}"
                for item in candidates[:4]
            )
        return "Local catalog matches are applicability candidates. Confirm hardware, firmware and vendor guidance."
    if question is Question.NEXT_STEPS:
        if industrial:
            attention = [
                name.replace("_", " ") for name in ("manufacturer", "product_family", "firmware", "encryption")
                if industrial["fields"].get(name, {}).get("status") in {"unknown", "conflicting"}
            ]
            if attention:
                return ("Resolve evidence gaps or conflicts for " + ", ".join(attention)
                        + ". Use an authorized inventory export or independent source before evaluating applicability.")
            return "Review provenance and compare the reported firmware with the vendor's official affected ranges."
        return "Review missing information, then select an offline advisory comparison or configuration review."
    raise ValueError("unsupported explanation")
