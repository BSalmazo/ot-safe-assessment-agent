"""Compatibility entry point for the passive MVP."""
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.application import assess_inventory
from src.authorization import deny_legacy_network
from src.cli import inventory_main
from src.contracts import RunStatus


def run(
    assets_path: str,
    policy_path: str,
    active_approved: bool,
    try_active_check: bool,
    run_proof: bool,
    capture_ctf_flags: bool,
    run_ctf_objectives: bool,
) -> str:
    if run_proof or capture_ctf_flags or run_ctf_objectives:
        deny_legacy_network()
    result = assess_inventory(
        assets_path, policy_path, simulate_banner=try_active_check, approved=active_approved,
    )
    if result.status is not RunStatus.SUCCEEDED:
        raise RuntimeError(result.reason or result.status)
    return str(result.report_path)


if __name__ == "__main__":
    raise SystemExit(inventory_main())
