"""Siemens capability registry, presentation projection and defensive follow-ups."""
from dataclasses import asdict

from .siemens_advisories import Advisory, Applicability, evaluate
from .siemens_identity import Identity, IdentityField
from .target_models import Recommendation

CAPABILITIES = {
    "normalized_identity_import": "available",
    "offline_advisory_evaluation": "available",
    "tcp_hint": "hypothesis_only",
    "offline_classic_pcap_headers": "available",
    "opc_ua_di_nodeset_import": "available",
    "raw_industrial_capture_decoder": "unavailable",
    "native_tia_diagnostic_export_parser": "unavailable",
    "live_simulator_identification": "unavailable",
    "live_plc_identification": "unavailable",
    "plc_write_or_control": "prohibited",
}


def summarize(identity: Identity, catalog: tuple[Advisory, ...], *, evaluate_advisories: bool) -> dict:
    fields = {}
    for field in IdentityField:
        rows = identity.resolve(field)
        value = identity.value(field)
        fields[field.value] = {
            "value": value,
            "status": "unknown" if not rows else "conflicting" if value is None else "unverified",
            "observations": [asdict(item) | {"confidence": item.confidence} for item in rows],
        }
    candidates = [evaluate(identity, record) for record in catalog] if evaluate_advisories else []
    return {
        "identity_status": (
            "conflicting" if any(item["status"] == "conflicting" for item in fields.values()) else
            "unverified" if identity.observations else "unknown"
        ),
        "fields": fields,
        "advisories": [
            {
                **asdict(candidate),
                "source_verification": "synthetic" if candidate.advisory.synthetic else "locally_declared_reference",
            }
            for candidate in candidates
        ],
        "advisory_evaluation": (
            "evaluated" if candidates else "catalog_missing_or_empty" if evaluate_advisories else "not_requested"
        ),
        "capabilities": CAPABILITIES.copy(),
    }


def recommend_siemens(view: dict, *, open_ports: tuple[int, ...], configuration_selected: bool) -> tuple[Recommendation, ...]:
    fields = view["fields"]
    recommendations = []

    def add(code: str, reason: str, requirements: tuple[str, ...], confidence: str,
            availability: str = "manual") -> None:
        recommendations.append(Recommendation(
            code, reason, ("operator-authorized offline review",), confidence, availability, requirements,
            operator_approval="approved local evidence import",
            expected_impact="offline processing and manual review; no device interaction",
        ))

    if view["identity_status"] != "unverified" or fields["product_family"]["value"] is None:
        add("siemens_verify_identity", "Identity remains unknown or has conflicting sources.",
            ("authorized diagnostic export", "asset binding"), "missing_information")
    if any(fields[key]["value"] is None for key in ("product_model", "mlfb", "hardware_revision")):
        add("siemens_verify_hardware", "Model, MLFB or hardware revision is incomplete or conflicting.",
            ("approved engineering inventory", "order number and hardware revision"), "missing_information")
    if fields["firmware_version"]["value"] is None:
        add("siemens_verify_firmware", "Firmware is unavailable or conflicting.",
            ("authorized firmware evidence",), "missing_information")
    if fields["protocol_variant"]["value"] is None:
        add("siemens_verify_protocol", "TCP reachability cannot establish a Siemens protocol variant.",
            ("documented interface and approved offline protocol evidence",), "hypothesis", "offline_import_only")
    elif fields["protocol_variant"]["value"] not in {"s7comm", "s7comm_plus", "iso_on_tcp"}:
        add("siemens_unsupported_protocol", "The declared variant has no supported identification adapter.",
            ("vendor or simulator documentation",), "declared", "unavailable")
    if any(item["disposition"] != Applicability.EXCLUDED for item in view["advisories"]):
        add("siemens_review_applicability", "Review hardware, firmware and scope conditions in the official record.",
            ("original advisory", "independently verified identity"), "hypothesis")
    if any(item["disposition"] == Applicability.CANDIDATE for item in view["advisories"]):
        add("siemens_validate_remediation", "Review the proposed mitigation and verify it after an approved change.",
            ("vendor guidance", "change record", "post-change offline evidence"), "hypothesis")
    if configuration_selected:
        add("review_configuration", "Review protection configuration and allowed engineering access.",
            ("approved configuration export", "documented engineering access policy"), "defensive_recommendation")
    if open_ports:
        add("siemens_review_exposure", "Review whether the observed TCP ports must be reachable within this zone.",
            ("segmentation rules", "approved management path", "observation provenance"), "defensive_recommendation")
    return tuple(recommendations)
