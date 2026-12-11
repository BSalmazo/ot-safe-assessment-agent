"""Offline assessment use case shared by presentation adapters."""
from collections.abc import Callable
from dataclasses import replace
import json
from ipaddress import ip_address
from pathlib import Path
from time import monotonic

from .authorization import AuthorizationError, authorize, scope_from_policy
from .collectors import passive_discovery, safe_banner_check
from .contracts import (
    AssessmentRun, Asset, AuthorizationDecision, DecisionCode, Evidence, Finding, Operation, RunEvent, RunStatus,
)
from .correlation import correlate_vulns
from .report import write_inventory_report
from .risk import prioritize


def _check(decision: AuthorizationDecision) -> None:
    if not decision.allowed:
        raise AuthorizationError(decision)


def assess_inventory(
    assets_path: str | Path,
    policy_path: str | Path,
    *,
    output_dir: Path = Path("data/reports"),
    simulate_banner: bool = False,
    approved: bool = False,
    cancelled: Callable[[], bool] = lambda: False,
    emit: Callable[[RunEvent], None] = lambda event: None,
) -> AssessmentRun:
    run = AssessmentRun()

    def finish(status: RunStatus, reason: str | None = None, path: Path | None = None,
               findings: tuple[Finding, ...] = ()) -> AssessmentRun:
        result = replace(run, status=status, reason=reason, report_path=path, findings=findings)
        emit(RunEvent(run.run_id, status, reason))
        return result

    emit(RunEvent(run.run_id, RunStatus.RUNNING))
    if cancelled():
        return finish(RunStatus.CANCELLED)
    try:
        import yaml
    except ImportError:
        return finish(RunStatus.FAILED, "missing_required_dependency")
    try:
        with Path(policy_path).open(encoding="utf-8") as policy_file:
            config = yaml.safe_load(policy_file)
        if not isinstance(config, dict):
            raise ValueError("invalid policy")
        scope = scope_from_policy(config)
    except (OSError, ValueError, TypeError, KeyError, RecursionError, yaml.YAMLError):
        return finish(RunStatus.DENIED, DecisionCode.INVALID_SCOPE)

    deadline = monotonic() + scope.timeout_ms / 1000
    try:
        with Path(assets_path).open(encoding="utf-8") as assets_file:
            rows = json.load(assets_file)
        if not isinstance(rows, list) or not rows:
            raise ValueError("empty inventory")
        asset_refs = {}
        for index, row in enumerate(rows, start=1):
            if cancelled():
                return finish(RunStatus.CANCELLED)
            if monotonic() >= deadline:
                return finish(RunStatus.DENIED, DecisionCode.BUDGET_DENIED)
            if not isinstance(row, dict):
                raise ValueError("invalid asset")
            asset_id = row["id"]
            address = row["ip"]
            if not isinstance(asset_id, str) or not asset_id or asset_id in asset_refs:
                raise ValueError("invalid asset identity")
            if not isinstance(address, str) or "%" in address:
                raise ValueError("invalid asset address")
            if any(not isinstance(row.get(field, ""), str) for field in ("vendor", "product", "version", "criticality")):
                raise ValueError("invalid inventory field")
            if type(row.get("exposed", False)) is not bool:
                raise ValueError("invalid exposure")
            asset = Asset(asset_id, ip_address(address))
            _check(authorize(scope, Operation.INVENTORY, asset))
            if simulate_banner:
                _check(authorize(scope, Operation.SIMULATED_BANNER, asset, approved=approved))
            asset_refs[asset_id] = f"asset-{index}"
    except AuthorizationError as error:
        return finish(RunStatus.DENIED, error.decision.code)
    except (OSError, ValueError, KeyError, RecursionError):
        return finish(RunStatus.FAILED, "invalid_inventory")

    simulated_banners = 0
    if simulate_banner:
        for row in rows:
            if cancelled():
                return finish(RunStatus.CANCELLED)
            if monotonic() >= deadline:
                return finish(RunStatus.DENIED, DecisionCode.BUDGET_DENIED)
            if safe_banner_check(row)["status"] == "simulated":
                simulated_banners += 1
    findings = prioritize(correlate_vulns(passive_discovery(rows)))
    if cancelled():
        return finish(RunStatus.CANCELLED)
    if monotonic() >= deadline:
        return finish(RunStatus.DENIED, DecisionCode.BUDGET_DENIED)
    try:
        path = write_inventory_report(
            findings, asset_refs, run.run_id, output_dir, simulated_banners=simulated_banners,
        )
    except OSError:
        return finish(RunStatus.FAILED, "report_write_failed")
    typed_findings = tuple(
        Finding(Evidence(index), row["risk_score"]) for index, row in enumerate(findings, start=1)
    )
    return finish(RunStatus.SUCCEEDED, path=path, findings=typed_findings)
