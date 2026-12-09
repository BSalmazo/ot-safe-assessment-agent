"""Structured migration status shared by application presentation adapters."""
from dataclasses import dataclass
from enum import StrEnum


class LegacyFeature(StrEnum):
    TARGET_ASSESSMENT = "target_assessment"
    NETWORK_DISCOVERY = "network_discovery"
    WEB_API_ASSESSMENT = "web_api_assessment"
    BRAIN_CHAT = "brain_chat"
    LAB_PROOF = "lab_proof"
    LAB_FLAGS = "lab_flags"
    LAB_OBJECTIVES = "lab_objectives"


@dataclass(frozen=True)
class UnavailableCapability:
    message: str
    prerequisites: tuple[str, ...]
    planned_phase: str
    reason: str = "network_disabled"
    status: str = "unavailable"


LEGACY_CAPABILITIES = {
    LegacyFeature.TARGET_ASSESSMENT: UnavailableCapability(
        "The legacy target pipeline is unavailable. Use assess for scoped TCP or fixture assessment.",
        ("shared job execution", "profile-specific authorized transport"), "04+",
    ),
    LegacyFeature.NETWORK_DISCOVERY: UnavailableCapability(
        "Legacy network discovery is unavailable. The assess command supports scoped TCP connections.",
        ("effective endpoint binding", "cancellable read-only discovery transport"), "05+",
    ),
    LegacyFeature.WEB_API_ASSESSMENT: UnavailableCapability(
        "Web and API assessment is temporarily unavailable.",
        ("web scope approval", "endpoint and redirect enforcement", "request budgets"), "05+",
    ),
    LegacyFeature.BRAIN_CHAT: UnavailableCapability(
        "Brain chat is temporarily unavailable. The Python analysis API can interpret typed findings.",
        ("job-scoped conversation", "outbound evidence and question policy", "response validation"), "06",
        reason="chat_migration_pending",
    ),
    LegacyFeature.LAB_PROOF: UnavailableCapability(
        "The legacy lab proof demo is temporarily unavailable.",
        ("isolated fixture runner", "approved synthetic evidence contract"), "05+",
    ),
    LegacyFeature.LAB_FLAGS: UnavailableCapability(
        "The legacy lab flag demo is temporarily unavailable.",
        ("offline fixture adapter", "synthetic-only output"), "05+",
    ),
    LegacyFeature.LAB_OBJECTIVES: UnavailableCapability(
        "Legacy lab objective execution is temporarily unavailable.",
        ("per-operation review", "isolated, non-destructive lab fixtures"), "05+",
    ),
}
