from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from ipaddress import ip_address, ip_network
from pathlib import Path
from typing import Any, Dict, List

import yaml


@dataclass
class PolicyDecision:
    allowed: bool
    reason: str


class PolicyEngine:
    def __init__(self, policy: Dict[str, Any]) -> None:
        self.policy = policy
        self.allowed_subnets = [ip_network(s) for s in policy.get("scope", {}).get("allowed_subnets", [])]
        self.allowed_assets = set(policy.get("scope", {}).get("allowed_assets", []))
        self.blocked_actions = set(policy.get("blocked_actions", []))
        self.allowed_actions = set(policy.get("allowed_actions", []))

    @classmethod
    def from_file(cls, path: str) -> "PolicyEngine":
        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
        return cls(data)

    def validate_asset_scope(self, asset: Dict[str, Any]) -> PolicyDecision:
        asset_id = asset.get("id", "")
        ip = asset.get("ip", "")

        if asset_id and self.allowed_assets and asset_id not in self.allowed_assets:
            return PolicyDecision(False, f"asset_not_allowed:{asset_id}")

        if ip and self.allowed_subnets:
            try:
                ip_obj = ip_address(ip)
            except ValueError:
                if self.policy.get("scope", {}).get("allow_hostnames", False):
                    return PolicyDecision(True, "hostname_in_scope")
                return PolicyDecision(False, f"hostname_not_allowed:{ip}")
            if not any(ip_obj in net for net in self.allowed_subnets):
                return PolicyDecision(False, f"ip_out_of_scope:{ip}")

        return PolicyDecision(True, "in_scope")

    def validate_action(self, action: str, active_approved: bool) -> PolicyDecision:
        if action in self.blocked_actions:
            return PolicyDecision(False, f"blocked_action:{action}")

        if self.policy.get("passive_only", True) and action not in {"passive_inventory_parse", "passive_log_parse"}:
            return PolicyDecision(False, "passive_only_mode")

        if action not in self.allowed_actions:
            return PolicyDecision(False, f"action_not_in_allowlist:{action}")

        explicit_approval_actions = action.startswith("safe_") or action.startswith("controlled_")
        if self.policy.get("require_explicit_active_approval", True) and explicit_approval_actions and not active_approved:
            return PolicyDecision(False, "active_not_approved")

        return PolicyDecision(True, "action_allowed")

    def check_change_window(self) -> PolicyDecision:
        cfg = self.policy.get("change_window", {})
        if not cfg.get("enabled", False):
            return PolicyDecision(True, "window_not_enforced")

        now = datetime.now().time()
        start = datetime.strptime(cfg.get("start", "00:00"), "%H:%M").time()
        end = datetime.strptime(cfg.get("end", "23:59"), "%H:%M").time()
        if not (start <= now <= end):
            return PolicyDecision(False, "outside_change_window")
        return PolicyDecision(True, "inside_change_window")

    def log_decision(self, decision: str) -> None:
        log_file = self.policy.get("logging", {}).get("decision_log_file", "data/reports/decisions.log")
        Path(log_file).parent.mkdir(parents=True, exist_ok=True)
        with open(log_file, "a", encoding="utf-8") as f:
            f.write(decision + "\n")
