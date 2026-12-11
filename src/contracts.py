"""Shared contracts for offline assessment and UI adapters."""
from dataclasses import dataclass, field
from datetime import time
from enum import StrEnum
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from pathlib import Path
from uuid import uuid4

IPAddress = IPv4Address | IPv6Address
IPNetwork = IPv4Network | IPv6Network


class Profile(StrEnum):
    OFFLINE_ANALYSIS = "offline_analysis"
    NETWORK_DISCOVERY = "network_discovery"
    OT_ASSESSMENT = "ot_assessment"
    AUTHORIZED_LAB = "authorized_lab"
    WEB_API_ASSESSMENT = "web_api_assessment"


class Operation(StrEnum):
    INVENTORY = "passive_inventory_parse"
    SIMULATED_BANNER = "safe_banner_check"
    NETWORK_DISCOVERY = "network_discovery"
    TCP_CONNECT = "tcp_connect"
    OT_READ_ONLY = "ot_read_only"
    LAB_NETWORK = "lab_network"
    WEB_API_NETWORK = "web_api_network"


class DecisionCode(StrEnum):
    ALLOWED = "allowed"
    INVALID_SCOPE = "invalid_scope"
    OUT_OF_SCOPE = "out_of_scope"
    OPERATION_DENIED = "operation_denied"
    APPROVAL_REQUIRED = "approval_required"
    INVALID_DESTINATION = "invalid_destination"
    REDIRECT_DENIED = "redirect_denied"
    BUDGET_DENIED = "budget_denied"
    NETWORK_DISABLED = "network_disabled"
    OUTSIDE_WINDOW = "outside_window"


@dataclass(frozen=True)
class AuthorizationDecision:
    code: DecisionCode

    @property
    def allowed(self) -> bool:
        return self.code is DecisionCode.ALLOWED


@dataclass(frozen=True)
class Scope:
    profile: Profile
    networks: tuple[IPNetwork, ...]
    asset_ids: frozenset[str]
    operations: frozenset[Operation]
    timeout_ms: int
    tcp_endpoints: frozenset[tuple[str, IPAddress, int]] = frozenset()
    change_window: tuple[time, time] | None = None
    allow_public_tcp: bool = False


@dataclass(frozen=True)
class Asset:
    asset_id: str
    address: IPAddress


@dataclass(frozen=True)
class Evidence:
    evidence_id: int
    source: str = "inventory"
    confidence: str = "declared"


@dataclass(frozen=True)
class Finding:
    evidence: Evidence
    risk_score: int


class RunStatus(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    DENIED = "denied"
    UNAVAILABLE = "unavailable"
    FAILED = "failed"
    CANCELLED = "cancelled"
    PARTIAL = "partial"


@dataclass(frozen=True)
class AssessmentRun:
    run_id: str = field(default_factory=lambda: uuid4().hex)
    status: RunStatus = RunStatus.PENDING
    reason: str | None = None
    report_path: Path | None = None
    findings: tuple[Finding, ...] = ()


@dataclass(frozen=True)
class RunEvent:
    run_id: str
    status: RunStatus
    reason: str | None = None
    stage: str | None = None
    completed: int | None = None
    total: int | None = None
    assessment_state: dict | None = None
    operation: dict | None = None
