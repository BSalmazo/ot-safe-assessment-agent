#!/usr/bin/env python3
from __future__ import annotations

import argparse
import builtins
import ipaddress
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import urlparse, urlunparse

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
from auto_agent import run_auto_loop  # noqa: E402
from brain import analyze_with_openai, build_brain_context, chat_with_openai  # noqa: E402
from connectivity import choose_base_url, run_preflight  # noqa: E402
from cve_research import run_cve_research  # noqa: E402
from knowledge import knowledge_summary, learned_flag_paths, remember_preflight, remember_run  # noqa: E402
from nmap_scan import service_fingerprint  # noqa: E402
from recon import run_http_recon  # noqa: E402
from state import (  # noqa: E402
    add_tactic_event,
    load_state,
    merge_credentials,
    merge_objectives,
    merge_ports,
    merge_services,
    save_state,
)
from tactics import planned_tactics, serialize_plan  # noqa: E402
from web_assessment import run_web_assessment  # noqa: E402


WEB_FINDING_TYPES = {
    "security_header_missing",
    "sensitive_path_exposed",
    "technology_disclosure",
    "technology_fingerprint",
    "vulnerability_signal",
    "sensitive_data_exposed",
    "session_cookie_weakness",
    "source_comment_disclosure",
    "client_side_trust_signal",
    "client_side_logic_disclosure",
    "parameter_tampering_surface",
    "database_error_disclosure",
    "hash_artifact_discovered",
    "encoded_secret_candidate",
    "api_surface_discovered",
    "auth_surface_discovered",
    "api_injection_signal",
    "business_logic_surface",
    "jwt_claims_analyzed",
    "jwt_weakness_signal",
    "idor_signal",
    "authenticated_object_access",
    "sqli_deep_signal",
    "path_traversal_signal",
    "ssrf_surface_discovered",
    "ssrf_behavior_signal",
    "upload_surface_discovered",
    "admin_action_surface",
    "assessment_budget_exhausted",
}

RESEARCH_FINDING_TYPES = {
    "cve_candidate",
    "exploit_reference",
}


DEFAULT_FLAG_PATHS = ["/flag", "/flag.txt", "/user.txt", "/root.txt", "/static/flag.txt"]
DEFAULT_FLAG_PATTERN = r"(HTB\{[^}]+\}|FLAG\{[^}]+\})"
HTTP_PORTS = [80, 8080, 8000, 5000, 3000, 8443, 443]
QUIET_MODE = False
DEFAULT_ARTIFACT_PATHS = [
    "/data/0",
    "/data/1",
    "/data/2",
    "/data/3",
    "/data/4",
    "/data/5",
    "/capture",
    "/capture/0",
    "/download",
    "/download/0",
    "/backup",
    "/backup.pcap",
    "/capture.pcap",
]


def normalize_target(raw_target: str, explicit_base_url: str | None) -> Dict[str, str]:
    parsed = urlparse(raw_target)
    if parsed.scheme in {"http", "https"} and parsed.hostname:
        return {
            "display": raw_target.rstrip("/"),
            "host": parsed.hostname,
            "base_url": explicit_base_url or raw_target.rstrip("/"),
        }
    return {
        "display": raw_target,
        "host": raw_target,
        "base_url": explicit_base_url or "",
    }


def print_step(step: int, total: int, label: str, status: str, detail: str = "") -> None:
    if QUIET_MODE:
        if step == 1 and status not in {"OK", "complete"}:
            builtins.print("Running assessment...", flush=True)
        return
    suffix = f" - {detail}" if detail else ""
    print(f"[{step}/{total}] {label}: {status}{suffix}", flush=True)


def print_brain_summary(analysis: Dict[str, Any]) -> None:
    print("\n== Brain Conclusion ==")
    if not analysis.get("enabled"):
        print(f"Status: {analysis.get('status', 'skipped')}")
        if analysis.get("error"):
            print(f"Reason: {analysis['error']}")
        return

    print(f"Model: {analysis.get('model')}")
    print(f"Status: {analysis.get('status')}")
    if analysis.get("verdict"):
        print(f"Verdict: {analysis['verdict']}")
    if analysis.get("executive_summary"):
        print(f"Summary: {analysis['executive_summary']}")

    if analysis.get("attack_path"):
        print("\nAttack path:")
        for item in analysis.get("attack_path", [])[:6]:
            print(f"- {item}")

    if analysis.get("proof_obtained"):
        print("\nProof obtained:")
        for item in analysis.get("proof_obtained", [])[:6]:
            print(f"- {item}")

    if analysis.get("business_impact"):
        print(f"\nImpact: {analysis['business_impact']}")

    if analysis.get("stop_reason"):
        print(f"Stop reason: {analysis['stop_reason']}")

    if analysis.get("blockers_or_gaps"):
        print("\nGaps:")
        for item in analysis.get("blockers_or_gaps", [])[:5]:
            print(f"- {item}")

    if analysis.get("remediation"):
        print("\nRemediation:")
        for item in analysis.get("remediation", [])[:6]:
            print(f"- {item}")

    findings = analysis.get("confirmed_findings") or []
    if findings:
        print("\nConfirmed:")
        for finding in findings[:5]:
            severity = str(finding.get("severity") or "info").upper()
            print(f"- [{severity}] {finding.get('title')}: {finding.get('evidence')}")

    modules = analysis.get("recommended_next_modules") or []
    if modules:
        print("\nNext modules:")
        for item in modules[:5]:
            print(f"- {item.get('module')}: {item.get('reason')}")

    if analysis.get("next_best_action"):
        print(f"\nNext best action: {analysis['next_best_action']}")


def print_compact_result(report: Dict[str, Any], report_path: str) -> None:
    summary = report.get("summary", {})
    print("\n== Result ==")
    print(f"Report: {report_path}")
    print(
        "Evidence: "
        f"credentials={summary.get('credentials_found', 0)} "
        f"web_findings={summary.get('web_findings', 0)} "
        f"cves={summary.get('cve_candidates', 0)} "
        f"cves_exploited={summary.get('cves_exploited', 0)} "
        f"access={summary.get('access_proven', 0)} "
        f"post_access={summary.get('post_access_signals', 0)}"
    )
    auto = report.get("auto") or {}
    if auto:
        print(f"Auto: {auto.get('stop_reason')} steps={len(auto.get('steps') or [])}")


def print_auto_conclusion(report: Dict[str, Any]) -> None:
    summary = report.get("summary", {})
    auto = report.get("auto") or {}
    narrative = auto.get("narrative") or {}
    print("\n== Conclusion ==")
    if narrative.get("outcome"):
        print(f"Outcome: {narrative['outcome']}")
    elif summary.get("cves_exploited", 0):
        print("Outcome: exploitable issue proven in controlled lab.")
    elif summary.get("credentials_found", 0) or summary.get("web_findings", 0):
        print("Outcome: security risk confirmed; exploitation proof pending or not applicable.")
    else:
        print("Outcome: no strong issue confirmed within the configured action budget.")
    print(
        "Proof: "
        f"credentials={summary.get('credentials_found', 0)} "
        f"web_findings={summary.get('web_findings', 0)} "
        f"cves={summary.get('cve_candidates', 0)} "
        f"cves_exploited={summary.get('cves_exploited', 0)} "
        f"access={summary.get('access_proven', 0)} "
        f"post_access={summary.get('post_access_signals', 0)}"
    )
    if narrative.get("attack_path"):
        print("Attack path:")
        for item in narrative["attack_path"][:8]:
            print(f"- {item}")
    elif auto:
        steps = auto.get("steps") or []
        if steps:
            print("Path:")
            for step in steps[:8]:
                added = step.get("added")
                suffix = f" added={added}" if added is not None else ""
                print(f"- {step.get('action')}: {step.get('status')}{suffix}")

    if narrative.get("proof"):
        print("Proof:")
        for item in narrative["proof"][:8]:
            print(f"- {item}")

    if narrative.get("not_proven"):
        print("Not proven:")
        for item in narrative["not_proven"][:8]:
            print(f"- {item}")

    print(f"Stop reason: {narrative.get('stop_reason') or auto.get('stop_reason')}")

    if narrative.get("remediation"):
        print("Remediation:")
        for item in narrative["remediation"][:8]:
            print(f"- {item}")


def _objective_sources(report: Dict[str, Any], objective_type: str) -> List[str]:
    sources: List[str] = []
    for item in report.get("objectives", []):
        if item.get("objective_type") == objective_type and item.get("success") is True:
            source = str(item.get("source") or "")
            if source and source not in sources:
                sources.append(source)
    return sources


def _operator_status(summary: Dict[str, Any]) -> str:
    if summary.get("access_proven", 0) and summary.get("post_access_signals", 0):
        return "PWNED WEB APP"
    if summary.get("access_proven", 0):
        return "ACCESS OBTAINED"
    if summary.get("cves_exploited", 0):
        return "EXPLOIT PROVEN"
    if summary.get("credentials_found", 0) or summary.get("web_findings", 0):
        return "SECURITY RISK FOUND"
    return "NO STRONG PROOF"


def _step_label(action: str) -> str:
    labels = {
        "http_recon": "Mapped web surface",
        "web_exposure_checks": "Checked exposed files/configs",
        "cve_research": "Checked known CVE leads",
        "api_surface_probe": "Mapped API endpoints",
        "auth_bypass_probe": "Tried auth bypass",
        "post_access_enum": "Reused session for post-access enum",
        "jwt_analysis": "Analyzed session/JWT",
        "idor_probe": "Tested object access/IDOR",
        "sqli_deep_probe": "Tested SQLi signals",
        "traversal_probe": "Tested traversal/LFI signals",
        "ssrf_probe": "Tested SSRF surfaces",
        "upload_surface_probe": "Mapped upload/file surfaces",
        "admin_action_probe": "Mapped admin/action surfaces",
        "targeted_fetch": "Fetched high-signal paths",
    }
    return labels.get(action, action.replace("_", " "))


def print_operator_result(report: Dict[str, Any], report_path: str) -> None:
    summary = report.get("summary", {})
    auto = report.get("auto") or {}
    narrative = auto.get("narrative") or {}
    steps = auto.get("steps") or []

    print("\n== Operator Result ==")
    print(f"Status: {_operator_status(summary)}")
    print(f"Report: {report_path}")
    print(
        "Scoreboard: "
        f"access={summary.get('access_proven', 0)} "
        f"post_access={summary.get('post_access_signals', 0)} "
        f"findings={summary.get('web_findings', 0)} "
        f"cves={summary.get('cves_exploited', 0)}"
    )

    wins = []
    for label, objective_type in [
        ("Auth bypass", "access_proven"),
        ("JWT/session intel", "jwt_claims_analyzed"),
        ("JWT weakness", "jwt_weakness_signal"),
        ("Post-access data", "post_access_enumeration"),
        ("IDOR/object access", "idor_signal"),
        ("Object data", "authenticated_object_access"),
        ("Privilege/admin signal", "privilege_escalation_signal"),
        ("Admin/action surface", "admin_action_surface"),
        ("SQLi signal", "sqli_deep_signal"),
        ("Traversal/LFI signal", "path_traversal_signal"),
        ("SSRF signal", "ssrf_behavior_signal"),
        ("Upload surface", "upload_surface_discovered"),
    ]:
        for source in _objective_sources(report, objective_type)[:2]:
            wins.append(f"{label}: {source}")

    if wins:
        print("\nConquered:")
        for item in wins[:10]:
            print(f"- {item}")

    executed = [step for step in steps if step.get("status") not in {"stop", "blocked", "skipped"}]
    if executed:
        print("\nExecuted:")
        for step in executed[:14]:
            added = step.get("added")
            suffix = f" -> +{added}" if isinstance(added, int) and added > 0 else ""
            print(f"- {_step_label(str(step.get('action') or ''))}: {step.get('status')}{suffix}")

    blocked = [step for step in steps if step.get("status") in {"blocked", "skipped"}]
    if blocked:
        print("\nBlocked:")
        for step in blocked[:8]:
            print(f"- {_step_label(str(step.get('action') or ''))}: {step.get('reason')}")
    else:
        print("\nBlocked: none")

    print(f"\nStop: {narrative.get('stop_reason') or auto.get('stop_reason')}")
    if narrative.get("not_proven"):
        print("Not proven:")
        for item in narrative["not_proven"][:4]:
            print(f"- {item}")


def format_ports(open_ports: List[int]) -> str:
    return ", ".join(str(port) for port in open_ports) if open_ports else "none"


def format_services(services: Dict[str, Any]) -> str:
    if not services:
        return "not fingerprinted"
    service_summary = []
    for port in sorted(services, key=lambda item: int(item)):
        service = services[port]
        label = service.get("name") or "unknown"
        if service.get("product"):
            label += f"/{service['product']}"
        if service.get("version"):
            label += f" {service['version']}"
        service_summary.append(f"{port}:{label}")
    return ", ".join(service_summary)


def candidate_base_urls(target: str, chosen_base_url: str, open_ports: List[int]) -> List[str]:
    urls = [chosen_base_url]
    for port in open_ports:
        if port not in HTTP_PORTS:
            continue
        scheme = "https" if port in {443, 8443} else "http"
        url = f"{scheme}://{target}" if port in {80, 443} else f"{scheme}://{target}:{port}"
        if url not in urls:
            urls.append(url)
    return urls


def build_asset(
    target: str,
    base_url: str,
    extra_paths: List[str],
    open_ports: List[int],
    extra_flag_urls: List[str],
    artifact_paths: List[str],
    credentials: List[Dict[str, Any]],
    include_ctf_objectives: bool,
) -> List[Dict[str, Any]]:
    flag_paths = []
    if include_ctf_objectives:
        for path in [*DEFAULT_FLAG_PATHS, *extra_paths]:
            if path not in flag_paths:
                flag_paths.append(path)

    flag_urls = []
    if include_ctf_objectives:
        for candidate in candidate_base_urls(target, base_url, open_ports):
            for path in flag_paths:
                flag_urls.append(f"{candidate.rstrip('/')}/{path.lstrip('/')}")
        for url in extra_flag_urls:
            if url not in flag_urls:
                flag_urls.append(url)

    artifact_urls = []
    for candidate in candidate_base_urls(target, base_url, open_ports):
        for path in artifact_paths:
            artifact_urls.append(f"{candidate.rstrip('/')}/{path.lstrip('/')}")

    return [
        {
            "id": "ctf-target",
            "ip": target,
            "vendor": "controlled-lab",
            "product": "Assessment Target",
            "version": "unknown",
            "zone": "authorized-scope",
            "criticality": "high",
            "exposed": True,
            "base_url": base_url,
            "open_ports": open_ports,
            "flag_pattern": DEFAULT_FLAG_PATTERN,
            "flag_paths": flag_paths,
            "flag_urls": flag_urls,
            "artifact_paths": artifact_paths,
            "artifact_urls": artifact_urls,
            "credentials": credentials,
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


def save_report(path: str, report: Dict[str, Any]) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)


def should_run_ctf_objectives(target_host: str, force_ctf: bool) -> bool:
    if force_ctf:
        return True
    try:
        return ipaddress.ip_address(target_host).is_private
    except ValueError:
        return False


def refresh_report_summary(report: Dict[str, Any]) -> None:
    objectives = report.get("objectives", [])
    report["summary"].update(
        {
            "access_proven": len(
                [x for x in objectives if x.get("objective_type") == "access_proven" and x.get("success") is True]
            ),
            "flags_captured": len(
                [x for x in objectives if x.get("objective_type") == "flag_captured" and x.get("success") is True]
            ),
            "user_flags_captured": len(
                [
                    x
                    for x in objectives
                    if x.get("objective_type") == "flag_captured" and x.get("success") is True and x.get("flag_scope") == "user"
                ]
            ),
            "root_flags_captured": len(
                [
                    x
                    for x in objectives
                    if x.get("objective_type") == "flag_captured" and x.get("success") is True and x.get("flag_scope") == "root"
                ]
            ),
            "credentials_found": len(
                [x for x in objectives if x.get("objective_type") == "credential_found" and x.get("success") is True]
            ),
            "flag_candidates": len(
                [x for x in objectives if x.get("objective_type") == "flag_candidate" and x.get("success") is True]
            ),
            "web_findings": len(
                [
                    x
                    for x in objectives
                    if x.get("objective_type")
                    in {
                        *WEB_FINDING_TYPES,
                    }
                    and x.get("success") is True
                ]
            ),
            "vulnerability_signals": len(
                [x for x in objectives if x.get("objective_type") == "vulnerability_signal" and x.get("success") is True]
            ),
            "cve_candidates": len(
                [x for x in objectives if x.get("objective_type") == "cve_candidate" and x.get("success") is True]
            ),
            "exploit_references": len(
                [x for x in objectives if x.get("objective_type") == "exploit_reference" and x.get("success") is True]
            ),
            "cves_exploited": len(
                [x for x in objectives if x.get("objective_type") == "cve_exploited" and x.get("success") is True]
            ),
            "post_access_signals": len(
                [
                    x
                    for x in objectives
                    if x.get("objective_type")
                    in {
                        "post_access_enumeration",
                        "privilege_escalation_signal",
                        "jwt_claims_analyzed",
                        "jwt_weakness_signal",
                        "idor_signal",
                        "authenticated_object_access",
                        "admin_action_surface",
                    }
                    and x.get("success") is True
                ]
            ),
            "objectives_successful": len([x for x in objectives if x.get("success") is True]),
        }
    )


def canonical_objective_source(objective: Dict[str, Any]) -> str:
    source = str(objective.get("canonical_source") or objective.get("source") or "")
    parsed = urlparse(source)
    if not parsed.netloc:
        return source
    return urlunparse(("https", parsed.hostname or parsed.netloc, parsed.path or "/", "", "", ""))


def dedupe_report_objectives(report: Dict[str, Any]) -> None:
    deduped: List[Dict[str, Any]] = []
    seen = set()
    for objective in report.get("objectives", []):
        if objective.get("objective_type") in WEB_FINDING_TYPES | RESEARCH_FINDING_TYPES:
            key = (
                objective.get("objective_type"),
                canonical_objective_source(objective),
                objective.get("evidence"),
                objective.get("reason"),
            )
        else:
            key = (objective.get("objective_type"), objective.get("source"), objective.get("evidence"), objective.get("reason"))
        if key in seen:
            continue
        deduped.append(objective)
        seen.add(key)
    report["objectives"] = deduped
    refresh_report_summary(report)


def add_runtime_context(
    report_path: str,
    target: str,
    ping_ok: bool,
    open_ports: List[int],
    base_url: str,
    http_context: Dict[str, Any],
    services: Dict[str, Any],
    plan: List[Dict[str, Any]],
    state_path: str,
) -> Dict[str, Any]:
    report = load_report(report_path)
    report["runtime_context"] = {
        "target": target,
        "ping_ok": ping_ok,
        "open_ports": open_ports,
        "base_url": base_url,
        "services": services,
        "http": http_context,
        "plan": plan,
        "state_path": state_path,
    }
    save_report(report_path, report)
    return report


def objective_source_scope(objective: Dict[str, Any]) -> str:
    if objective.get("flag_scope"):
        return str(objective["flag_scope"])
    source = (objective.get("source") or "").lower()
    if "root.txt" in source or "/root/" in source or "proof.txt" in source:
        return "root"
    if "user.txt" in source or "/home/" in source or "local.txt" in source:
        return "user"
    if "flag.txt" in source or source.endswith("/flag"):
        return "generic"
    return "unknown"


def dedupe_objectives(objectives: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    deduped = []
    seen = set()
    for objective in objectives:
        if objective.get("objective_type") in WEB_FINDING_TYPES | RESEARCH_FINDING_TYPES:
            key = (
                objective.get("objective_type"),
                canonical_objective_source(objective),
                objective.get("evidence"),
                objective.get("reason"),
            )
        else:
            key = (objective.get("objective_type"), objective.get("source"), objective.get("evidence"))
        if key in seen:
            continue
        deduped.append(objective)
        seen.add(key)
    return deduped


def print_summary(report: Dict[str, Any], report_path: str, verbose: bool) -> None:
    summary = report.get("summary", {})
    objectives = dedupe_objectives(report.get("objectives", []))
    successful = [objective for objective in objectives if objective.get("success") is True]
    captured_flags = [
        objective
        for objective in successful
        if objective.get("objective_type") == "flag_captured" and objective.get("evidence")
    ]
    user_flags = [objective for objective in captured_flags if objective_source_scope(objective) == "user"]
    root_flags = [objective for objective in captured_flags if objective_source_scope(objective) == "root"]
    generic_flags = [objective for objective in captured_flags if objective_source_scope(objective) in {"generic", "unknown"}]
    candidates = [
        objective
        for objective in successful
        if objective.get("objective_type") == "flag_candidate" and objective.get("evidence")
    ]
    credentials = [
        objective
        for objective in successful
        if objective.get("objective_type") == "credential_found" and objective.get("evidence")
    ]
    access = [
        objective
        for objective in successful
        if objective.get("objective_type") == "access_proven" and objective.get("evidence")
    ]
    authenticated_access = [
        objective for objective in access if not str(objective.get("evidence", "")).startswith("anonymous_login:")
    ]
    post_access = [
        objective
        for objective in successful
        if objective.get("objective_type")
        in {
            "post_access_enumeration",
            "privilege_escalation_signal",
            "jwt_claims_analyzed",
            "jwt_weakness_signal",
            "idor_signal",
            "authenticated_object_access",
            "admin_action_surface",
        }
        and objective.get("evidence")
    ]
    security_findings = [
        objective
        for objective in successful
        if objective.get("objective_type")
        in WEB_FINDING_TYPES
        and objective.get("evidence")
    ]

    print("\n== Result ==")
    if root_flags:
        status = "privileged proof captured"
    elif user_flags:
        status = "user proof captured; privileged proof pending"
    elif generic_flags:
        status = "proof captured"
    elif authenticated_access:
        status = "access proven; flag/proof pending"
    elif credentials:
        status = "credentials found; access pending"
    elif security_findings:
        status = "security findings detected"
    elif access:
        status = "anonymous service access detected"
    else:
        status = "not solved yet"
    print(f"Status: {status}")
    print(
        "Objective progress: "
        f"access={'yes' if access else 'no'} "
        f"user={'yes' if user_flags else 'no'} "
        f"root/admin={'yes' if root_flags else 'no'} "
        f"generic={'yes' if generic_flags else 'no'}"
    )
    print(f"Report: {report_path}")
    print(
        "Evidence: "
        f"flags={summary.get('flags_captured', 0)} "
        f"user={len(user_flags)} "
        f"root={len(root_flags)} "
        f"candidates={summary.get('flag_candidates', 0)} "
        f"credentials={summary.get('credentials_found', 0)} "
        f"access={summary.get('access_proven', 0)} "
        f"web_findings={summary.get('web_findings', 0)} "
        f"vuln_signals={summary.get('vulnerability_signals', 0)} "
        f"cves={summary.get('cve_candidates', 0)} "
        f"cves_exploited={summary.get('cves_exploited', 0)}"
    )

    if captured_flags:
        print("\nProof values:")
        if user_flags:
            for objective in user_flags:
                print(f"- user: {objective.get('evidence')} ({objective.get('source')})")
        else:
            print("- user: not found yet")
        if root_flags:
            for objective in root_flags:
                print(f"- root/admin: {objective.get('evidence')} ({objective.get('source')})")
        else:
            print("- root/admin: not found yet")
        for objective in generic_flags:
            print(f"- generic: {objective.get('evidence')} ({objective.get('source')})")

    if security_findings:
        print("\nSecurity findings:")
        for finding in security_findings[:10]:
            severity = str(finding.get("severity") or "info").upper()
            evidence = " ".join(str(finding.get("evidence") or "").split())[:180]
            reason = f" - {finding.get('reason')}" if finding.get("reason") else ""
            source = finding.get("canonical_source") or finding.get("source")
            print(f"- [{severity}] {finding.get('objective_type')}: {evidence} ({source}){reason}")

    if credentials:
        print("\nCredentials:")
        for credential in credentials:
            print(f"- {credential.get('evidence')} from {credential.get('source')}")
    cve_candidates = [
        objective
        for objective in successful
        if objective.get("objective_type") in {"cve_candidate", "exploit_reference"} and objective.get("evidence")
    ]
    if cve_candidates:
        print("\nCVE / exploit research:")
        for item in cve_candidates[:8]:
            severity = str(item.get("severity") or "info").upper()
            reason = f" - {item.get('reason')}" if item.get("reason") else ""
            print(f"- [{severity}] {item.get('evidence')} ({item.get('source')}){reason}")
    cve_exploits = [
        objective
        for objective in successful
        if objective.get("objective_type") == "cve_exploited" and objective.get("evidence")
    ]
    if cve_exploits:
        print("\nCVE validation:")
        for item in cve_exploits[:5]:
            print(f"- [OK] {item.get('cve')}: {item.get('evidence')} ({item.get('source')})")
    if access:
        print("\nAccess proof:")
        for item in access:
            print(f"- {item.get('evidence')} via {item.get('source')}")
    if post_access:
        print("\nPost-access signals:")
        for item in post_access[:5]:
            label = "privilege signal" if item.get("objective_type") == "privilege_escalation_signal" else "post-access"
            evidence = " ".join(str(item.get("evidence", "")).split())[:220]
            print(f"- {label}: {evidence}")
    if candidates:
        print("\nCandidates (not confirmed flags):")
        for candidate in candidates:
            print(f"- {candidate.get('evidence')} from {candidate.get('source')}")

    if user_flags and not root_flags:
        print("\nNext objective: privileged/root proof still missing.")
    elif not captured_flags and credentials:
        print("\nNext objective: credentials found; continue with service login and post-access enumeration.")

    if not objectives:
        print("\nNo objectives configured or attempted.")
        return

    if not verbose:
        print("\nUse --verbose for all attempts and recon details.")
        return

    print("\nAttempts:")
    for objective in objectives:
        status = "OK" if objective.get("success") else "MISS"
        kind = objective.get("objective_type")
        source = objective.get("source") or "-"
        evidence = objective.get("evidence") or objective.get("reason") or "-"
        print(f"- [{status}] {kind} source={source} evidence={evidence}")


def print_learning_summary() -> None:
    summary = knowledge_summary()
    learned_paths = summary.get("learned_flag_paths", [])
    print("\n== Learning ==")
    print(
        f"Memory: {summary['path']} | "
        f"{summary['entries']} "
        f"(success={summary['successful_objectives']}, failed={summary['failed_objectives']})"
    )
    print(f"Reusable paths: {', '.join(learned_paths[:10]) if learned_paths else 'none yet'}")


def print_target_status(
    target: str,
    ping_ok: bool,
    open_ports: List[int],
    base_url: str,
    services: Dict[str, Any],
    verbose: bool,
    ctf_mode: bool,
) -> None:
    print("\n== Target ==")
    print(f"Destination: {target}")
    print(f"Status: {'connected' if ping_ok or open_ports else 'unreachable'}")
    print(f"Open ports: {format_ports(open_ports)}")
    print(f"Web: {base_url}")
    print(f"Services: {format_services(services)}")
    if not verbose:
        return
    if 21 in open_ports:
        print("Context: FTP detected, trying anonymous access and text flag retrieval")
    if ctf_mode and (80 in open_ports or 8080 in open_ports or 8000 in open_ports):
        print("Context: HTTP detected, trying common CTF flag paths")
    if 22 in open_ports:
        print("Context: SSH detected, holding for credential/objective modules")


def print_http_context(context: Dict[str, Any], verbose: bool) -> None:
    pages = context.get("pages", [])
    paths = context.get("discovered_paths", [])
    if not pages and not paths:
        return

    print("\n== HTTP Context ==")
    if not verbose:
        first_page = pages[0] if pages else {}
        title = f" title={first_page['title']!r}" if first_page.get("title") else ""
        print(f"Pages: {len(pages)} | Paths: {len(paths)}{title}")
        return

    for page in pages[:10]:
        title = f" title={page['title']!r}" if page.get("title") else ""
        forms = f" forms={len(page.get('forms', []))}" if page.get("forms") else ""
        print(f"- {page['status']} {page['url']}{title}{forms} links={page.get('links_found', 0)}")
    if paths:
        print(f"Discovered paths: {', '.join(paths[:15])}")


def print_plan(plan: List[Dict[str, Any]], verbose: bool) -> None:
    if not plan:
        return
    print("\n== Plan ==")
    if not verbose:
        phases = sorted({tactic["phase"] for tactic in plan})
        print(f"Queued tactics: {len(plan)} ({', '.join(phases)})")
        return
    for tactic in plan[:5 if not verbose else len(plan)]:
        print(f"- {tactic['phase']}: {tactic['name']}")


def main() -> int:
    global QUIET_MODE
    parser = argparse.ArgumentParser(description="Controlled vulnerability/objective agent")
    parser.add_argument("target", help="Target IP, hostname, or URL, for example 10.129.58.3 or https://example.com")
    parser.add_argument("--base-url", help="Base URL. Defaults to http://<target>")
    parser.add_argument("--policy", default="config/policy_controlled.yaml", help="Policy file")
    parser.add_argument("--no-learn", action="store_true", help="Do not write this run to the local knowledge file")
    parser.add_argument("--skip-preflight", action="store_true", help="Skip ping/common-port connectivity checks")
    parser.add_argument("--verbose", action="store_true", help="Print detailed recon and all attempts")
    parser.add_argument("--brain", action="store_true", help="Use OpenAI as a reasoning layer after local collection")
    parser.add_argument("--brain-model", default=os.environ.get("OPENAI_MODEL", "gpt-4o-mini"), help="OpenAI model for --brain")
    parser.add_argument("--nuclei", action="store_true", help="Run nuclei templates during web assessment. Disabled by default because it can be slow.")
    parser.add_argument("--research", action="store_true", help="Research CVE/exploit candidates from discovered fingerprints using online/local sources")
    parser.add_argument("--ctf", action="store_true", help="Enable flag-oriented CTF objectives for public hostnames")
    parser.add_argument("--quiet", action="store_true", help="Hide detailed logs and print only the final conclusion")
    parser.add_argument("--operator", action="store_true", help="Print a concise operator-focused result: conquered, executed, blocked")
    parser.add_argument("--chat", action="store_true", help="Start an interactive chat with the Brain after the assessment")
    parser.add_argument("--auto", action="store_true", help="Run autonomous action loop until proof, exhaustion, or a blocker")
    parser.add_argument("--max-steps", type=int, default=8, help="Maximum autonomous action steps for --auto")
    parser.add_argument(
        "--aggressive",
        action="store_true",
        help="Treat the target as authorized and enable active validation regardless of network/domain.",
    )
    parser.add_argument(
        "--ask-before-exploit",
        action="store_true",
        help="Pause for confirmation before active exploit-validation actions.",
    )
    parser.add_argument(
        "--active-lab",
        action="store_true",
        help="Compatibility alias for active validation on controlled labs. Prefer --aggressive for authorized targets.",
    )
    parser.add_argument(
        "--brain-share-secrets",
        action="store_true",
        help="Allow the brain context to include discovered credentials/flags instead of redacting them",
    )
    args = parser.parse_args()
    if args.aggressive:
        args.auto = True
        args.operator = True
    if args.auto:
        args.quiet = True
        args.brain = True
        args.research = True
    QUIET_MODE = args.quiet
    total_steps = 6 if args.brain else 5

    normalized = normalize_target(args.target, args.base_url)
    display_target = normalized["display"]
    target_host = normalized["host"]
    explicit_base_url = normalized["base_url"]
    run_ctf_checks = should_run_ctf_objectives(target_host, args.ctf)

    target_state = load_state(display_target)
    target_state["ctf_mode"] = run_ctf_checks

    if not args.quiet:
        print("== Agent ==", flush=True)
        print(f"Destination: {display_target}", flush=True)

    open_ports: List[int] = []
    ping_ok = False
    if not args.skip_preflight:
        print_step(1, total_steps, "Connectivity", "checking VPN route and common ports")
        preflight = run_preflight(target_host)
        ping_ok = preflight.ping_ok
        open_ports = preflight.open_ports
        target_state["connectivity"] = {
            "ping_ok": ping_ok,
            "open_ports": open_ports,
        }
        merge_ports(target_state, open_ports)
        add_tactic_event(
            target_state,
            "preflight_connectivity",
            "connectivity",
            "success" if preflight.reachable else "failed",
            {"ping_ok": ping_ok, "open_ports": open_ports},
        )
        if not preflight.reachable:
            print_step(1, total_steps, "Connectivity", "failed", "target did not answer ping or common TCP probes")
            print("ERROR: target is not reachable by ICMP ping or common TCP ports.", file=sys.stderr)
            print("Check HTB VPN, machine status, target IP, and routing.", file=sys.stderr)
            if not args.no_learn:
                remember_preflight(display_target, ping_ok, open_ports)
                save_state(target_state)
            return 2
        print_step(
            1,
            total_steps,
            "Connectivity",
            "OK",
            f"ping={'yes' if ping_ok else 'no'} ports={format_ports(open_ports)}",
        )
    else:
        print_step(1, total_steps, "Connectivity", "skipped")

    print_step(2, total_steps, "Fingerprint", "running nmap service detection")
    nmap_result = service_fingerprint(target_host, open_ports)
    if nmap_result.get("available"):
        merge_ports(target_state, nmap_result.get("ports", []))
        merge_services(target_state, nmap_result.get("services", {}))
        add_tactic_event(
            target_state,
            "nmap_service_fingerprint",
            "fingerprint",
            "success",
            {"ports": nmap_result.get("ports", []), "args": nmap_result.get("args", [])},
        )
        print_step(
            2,
            total_steps,
            "Fingerprint",
            "OK",
            f"services={len(nmap_result.get('services', {}))}",
        )
    else:
        add_tactic_event(
            target_state,
            "nmap_service_fingerprint",
            "fingerprint",
            "skipped",
            {"reason": "nmap_not_available_or_failed", "args": nmap_result.get("args", [])},
        )
        print_step(2, total_steps, "Fingerprint", "skipped", "nmap unavailable or scan failed")

    open_ports = sorted(set(open_ports) | set(target_state.get("ports", [])))
    base_url = explicit_base_url or choose_base_url(target_host, open_ports)
    services = target_state.get("services", {})
    initial_plan = serialize_plan(planned_tactics(target_state))
    if not args.skip_preflight:
        if not args.quiet:
            print_target_status(display_target, ping_ok, open_ports, base_url, services, args.verbose, run_ctf_checks)
        if not args.no_learn:
            remember_preflight(display_target, ping_ok, open_ports)
    if not args.quiet:
        print_plan(initial_plan, args.verbose)

    base_urls = candidate_base_urls(target_host, base_url, open_ports)
    print_step(3, total_steps, "HTTP recon", "running", ", ".join(base_urls[:3]))
    http_context = run_http_recon(base_urls)
    target_state["http"] = http_context
    add_tactic_event(
        target_state,
        "http_recon",
        "enumeration",
        "success" if http_context.get("pages") or http_context.get("discovered_paths") else "miss",
        {"pages": len(http_context.get("pages", [])), "paths": len(http_context.get("discovered_paths", []))},
    )
    print_step(
        3,
        total_steps,
        "HTTP recon",
        "OK" if http_context.get("pages") or http_context.get("discovered_paths") else "miss",
        f"pages={len(http_context.get('pages', []))} paths={len(http_context.get('discovered_paths', []))}",
    )
    if not args.quiet:
        print_http_context(http_context, args.verbose)

    extra_paths = [*learned_flag_paths(), *http_context.get("discovered_paths", [])]
    artifact_paths = []
    for path in [*DEFAULT_ARTIFACT_PATHS, *http_context.get("discovered_paths", [])]:
        lower_path = path.lower()
        looks_artifact = any(
            token in lower_path
            for token in (
                "data",
                "capture",
                "download",
                "backup",
                "pcap",
                "log",
                "debug",
                "config",
                "internal",
                "status",
                "api/",
                "vulnerable",
            )
        )
        if looks_artifact and path not in artifact_paths:
            artifact_paths.append(path)

    extra_flag_urls = []
    for candidate in base_urls:
        for path in http_context.get("discovered_paths", []):
            extra_flag_urls.append(f"{candidate.rstrip('/')}/{path.lstrip('/')}")
    asset_path = write_runtime_asset(
        build_asset(
            target_host,
            base_url,
            extra_paths,
            open_ports,
            extra_flag_urls,
            artifact_paths,
            target_state.get("credentials", []),
            run_ctf_checks,
        )
    )

    print_step(4, total_steps, "Assessment", "running", "objectives, exposures, web checks")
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
        print_step(4, total_steps, "Assessment", "failed", str(exc))
        print(f"ERROR: {exc}", file=sys.stderr)
        save_state(target_state)
        return 1
    except Exception as exc:
        print_step(4, total_steps, "Assessment", "failed", f"{type(exc).__name__}: {exc}")
        print("ERROR: objective engine stopped unexpectedly; state was saved for debugging.", file=sys.stderr)
        save_state(target_state)
        return 1

    report = load_report(report_path)
    web_findings = run_web_assessment(
        base_urls,
        display_target,
        include_nuclei=args.nuclei,
        extra_paths=http_context.get("discovered_paths", []),
    )
    if web_findings:
        report.setdefault("objectives", []).extend(web_findings)
        dedupe_report_objectives(report)
        save_report(report_path, report)
    if args.research:
        research_findings = run_cve_research(report)
        if research_findings:
            report.setdefault("objectives", []).extend(research_findings)
            dedupe_report_objectives(report)
            save_report(report_path, report)
    summary = report.get("summary", {})
    print_step(
        4,
        total_steps,
        "Assessment",
        "complete",
        f"success={summary.get('objectives_successful', 0)} web_findings={summary.get('web_findings', 0)} flags={summary.get('flags_captured', 0)}",
    )
    merge_objectives(target_state, report.get("objectives", []))
    merge_credentials(target_state, report.get("objectives", []))
    target_state.setdefault("reports", []).append(report_path)
    final_plan = serialize_plan(planned_tactics(target_state))
    state_path = save_state(target_state)
    report = add_runtime_context(
        report_path,
        display_target,
        ping_ok,
        open_ports,
        base_url,
        http_context,
        services,
        final_plan,
        state_path,
    )
    if args.auto:
        report = run_auto_loop(
            report,
            display_target,
            base_urls,
            include_nuclei=args.nuclei,
            max_steps=args.max_steps,
            brain_model=args.brain_model,
            use_brain_summary=args.brain,
            allow_active=args.active_lab,
            aggressive=args.aggressive,
            ask_before_exploit=args.ask_before_exploit,
        )
        dedupe_report_objectives(report)
        save_report(report_path, report)
    if args.brain:
        if args.auto and report.get("brain_analysis"):
            brain_context = report.get("brain_context") or build_brain_context(report, share_secrets=args.brain_share_secrets)
            brain_analysis = report["brain_analysis"]
        else:
            print_step(5, total_steps, "Brain", "analyzing", args.brain_model)
            brain_context = build_brain_context(report, share_secrets=args.brain_share_secrets)
            brain_analysis = analyze_with_openai(brain_context, model=args.brain_model)
            report["brain_context"] = brain_context
            report["brain_analysis"] = brain_analysis
            save_report(report_path, report)
        if brain_analysis.get("enabled"):
            add_tactic_event(
                target_state,
                "openai_brain_analysis",
                "reasoning",
                "success",
                {"model": brain_analysis.get("model"), "status": brain_analysis.get("status")},
            )
        else:
            add_tactic_event(
                target_state,
                "openai_brain_analysis",
                "reasoning",
                "skipped",
                {"status": brain_analysis.get("status"), "error": brain_analysis.get("error")},
            )
        state_path = save_state(target_state)
        report["runtime_context"]["state_path"] = state_path
        save_report(report_path, report)
        if not args.auto:
            print_step(
                5,
                total_steps,
                "Brain",
                "complete" if brain_analysis.get("enabled") else "skipped",
                brain_analysis.get("status") or brain_analysis.get("error", ""),
            )
    if not args.no_learn:
        print_step(total_steps, total_steps, "Learning", "updating local memory")
        remember_run(display_target, report)
    else:
        print_step(total_steps, total_steps, "Learning", "skipped")
    if args.operator:
        print_operator_result(report, report_path)
    elif args.quiet:
        print_compact_result(report, report_path)
    else:
        print_summary(report, report_path, args.verbose)
    if args.auto and not args.operator:
        print_auto_conclusion(report)
    if args.brain and not args.operator:
        print_brain_summary(report.get("brain_analysis") or {})
    if args.chat:
        brain_context = report.get("brain_context") or build_brain_context(report, share_secrets=args.brain_share_secrets)
        print("\n== Chat ==")
        print("Type 'exit' to finish.")
        while True:
            try:
                question = input("> ").strip()
            except EOFError:
                break
            if question.lower() in {"exit", "quit", "sair"}:
                break
            if not question:
                continue
            print(chat_with_openai(brain_context, question, model=args.brain_model))
    if not args.no_learn and not args.quiet:
        print_learning_summary()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
