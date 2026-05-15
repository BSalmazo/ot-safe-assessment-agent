#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List

ROOT_DIR = Path(__file__).resolve().parent
VENV_PYTHON = ROOT_DIR / ".venv" / "bin" / "python"


def ensure_runtime() -> None:
    running_in_venv = Path(sys.prefix).resolve() == (ROOT_DIR / ".venv").resolve()

    if running_in_venv:
        try:
            import yaml  # noqa: F401
        except ModuleNotFoundError:
            subprocess.check_call(
                [str(VENV_PYTHON), "-m", "pip", "--disable-pip-version-check", "install", "-q", "-r", str(ROOT_DIR / "requirements.txt")]
            )
        return

    if not VENV_PYTHON.exists():
        subprocess.check_call([sys.executable, "-m", "venv", str(ROOT_DIR / ".venv")])

    subprocess.check_call(
        [str(VENV_PYTHON), "-m", "pip", "--disable-pip-version-check", "install", "-q", "-r", str(ROOT_DIR / "requirements.txt")]
    )
    os.execv(str(VENV_PYTHON), [str(VENV_PYTHON), str(Path(__file__).resolve()), *sys.argv[1:]])


ensure_runtime()

sys.path.insert(0, str(ROOT_DIR / "src"))

from agent import run  # noqa: E402
from knowledge import learned_flag_paths, remember_run  # noqa: E402


DEFAULT_FLAG_PATHS = ["/flag", "/flag.txt", "/user.txt", "/root.txt", "/static/flag.txt"]
DEFAULT_FLAG_PATTERN = r"(HTB\{[^}]+\}|FLAG\{[^}]+\}|[a-fA-F0-9]{32})"


def build_asset(target: str, base_url: str, extra_paths: List[str]) -> List[Dict[str, Any]]:
    flag_paths = []
    for path in [*DEFAULT_FLAG_PATHS, *extra_paths]:
        if path not in flag_paths:
            flag_paths.append(path)

    return [
        {
            "id": "ctf-target",
            "ip": target,
            "vendor": "HackTheBox",
            "product": "CTF Machine",
            "version": "unknown",
            "zone": "htb-vpn",
            "criticality": "high",
            "exposed": True,
            "base_url": base_url,
            "flag_pattern": DEFAULT_FLAG_PATTERN,
            "flag_paths": flag_paths,
        }
    ]


def write_runtime_asset(asset: List[Dict[str, Any]]) -> str:
    path = Path("data/assets_runtime.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(asset, f, indent=2)
    return str(path)


def load_report(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def print_summary(report: Dict[str, Any], report_path: str) -> None:
    summary = report.get("summary", {})
    objectives = report.get("objectives", [])

    print("\n== Agent Result ==")
    print(f"Report: {report_path}")
    print(f"Objectives successful: {summary.get('objectives_successful', 0)}")
    print(f"Flags captured: {summary.get('flags_captured', 0)}")
    print(f"Access proven: {summary.get('access_proven', 0)}")
    print(f"CVEs exploited: {summary.get('cves_exploited', 0)}")

    if not objectives:
        print("\nNo objectives configured or attempted.")
        return

    print("\nObjectives:")
    for objective in objectives:
        status = "OK" if objective.get("success") else "MISS"
        kind = objective.get("objective_type")
        source = objective.get("source") or "-"
        evidence = objective.get("evidence") or objective.get("reason") or "-"
        print(f"- [{status}] {kind} source={source} evidence={evidence}")


def main() -> int:
    parser = argparse.ArgumentParser(description="CTF/OT objective agent")
    parser.add_argument("target", help="Target IP or hostname, for example 10.129.58.3")
    parser.add_argument("--base-url", help="Base URL. Defaults to http://<target>")
    parser.add_argument("--policy", default="config/policy_htb.yaml", help="Policy file")
    parser.add_argument("--no-learn", action="store_true", help="Do not write this run to the local knowledge file")
    args = parser.parse_args()

    base_url = args.base_url or f"http://{args.target}"
    extra_paths = learned_flag_paths()
    asset_path = write_runtime_asset(build_asset(args.target, base_url, extra_paths))

    try:
        report_path = run(
            asset_path,
            args.policy,
            active_approved=False,
            try_active_check=False,
            run_proof=False,
            capture_ctf_flags=False,
            run_ctf_objectives=True,
        )
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    report = load_report(report_path)
    if not args.no_learn:
        remember_run(args.target, report)
    print_summary(report, report_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
