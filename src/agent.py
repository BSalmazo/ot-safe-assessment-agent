from __future__ import annotations

import argparse
import json
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List

from collectors import passive_discovery, safe_banner_check
from correlation import correlate_vulns
from policy import PolicyEngine
from report import write_report
from risk import prioritize


def append_audit(policy: Dict[str, Any], line: str) -> None:
    log_file = policy.get("logging", {}).get("audit_log_file", "data/reports/audit.log")
    Path(log_file).parent.mkdir(parents=True, exist_ok=True)
    with open(log_file, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def load_assets(path: str) -> List[Dict[str, Any]]:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def run(assets_path: str, policy_path: str, active_approved: bool, try_active_check: bool) -> str:
    pe = PolicyEngine.from_file(policy_path)
    assets = load_assets(assets_path)

    window = pe.check_change_window()
    pe.log_decision(f"{datetime.utcnow().isoformat()} check_change_window {window.allowed} {window.reason}")
    if not window.allowed:
        raise RuntimeError(f"blocked: {window.reason}")

    in_scope_assets: List[Dict[str, Any]] = []
    for a in assets:
        d = pe.validate_asset_scope(a)
        pe.log_decision(f"{datetime.utcnow().isoformat()} validate_asset_scope {a.get('id')} {d.allowed} {d.reason}")
        if d.allowed:
            in_scope_assets.append(a)

    action = "passive_inventory_parse"
    d = pe.validate_action(action, active_approved)
    pe.log_decision(f"{datetime.utcnow().isoformat()} validate_action {action} {d.allowed} {d.reason}")
    if not d.allowed:
        raise RuntimeError(f"blocked: {d.reason}")

    observations = passive_discovery(in_scope_assets)
    append_audit(pe.policy, f"{datetime.utcnow().isoformat()} passive_discovery assets={len(in_scope_assets)}")

    # Coleta ativa mínima opcional (ainda segura); tenta executar quando solicitado.
    if try_active_check:
        active_action = "safe_banner_check"
        d2 = pe.validate_action(active_action, active_approved)
        pe.log_decision(f"{datetime.utcnow().isoformat()} validate_action {active_action} {d2.allowed} {d2.reason}")
        if not d2.allowed:
            raise RuntimeError(f"blocked: {d2.reason}")
        for a in in_scope_assets:
            _ = safe_banner_check(a)
            append_audit(pe.policy, f"{datetime.utcnow().isoformat()} safe_banner_check asset={a.get('id')} simulated=true")

    correlated = correlate_vulns(observations)
    prioritized = prioritize(correlated)
    report_path = write_report(prioritized)

    append_audit(pe.policy, f"{datetime.utcnow().isoformat()} report_generated path={report_path}")
    return report_path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="OT Security Assessment Agent - Safe MVP")
    parser.add_argument("--assets", required=True, help="Path to assets JSON")
    parser.add_argument("--policy", required=True, help="Path to policy YAML")
    parser.add_argument("--active-approved", action="store_true", help="Allow minimal active checks")
    parser.add_argument("--try-active-check", action="store_true", help="Try safe minimal active check flow")
    args = parser.parse_args()

    path = run(args.assets, args.policy, args.active_approved, args.try_active_check)
    print(path)
