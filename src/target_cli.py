"""CLI adapter for the single-target workflow."""
from argparse import ArgumentParser, Namespace
from dataclasses import asdict
import json
from pathlib import Path
import sys

from .contracts import Profile, RunStatus
from .presentation import (
    assessment_summary, event_text, finding_lines, identification_lines, industrial_lines, inventory_lines,
    operational_lines, recommendation_lines, reconciled_service_lines, result_view, service_lines, siemens_lines,
)
from .target_models import FollowUp, Mode, TargetRequest


def add_target_arguments(parser: ArgumentParser, *, reusable: bool = False) -> None:
    parser.add_argument("target", metavar="IP", help="Single literal IP address listed in the authorized scope")
    parser.add_argument("--asset-id", required=not reusable, help="Asset identifier in the policy")
    parser.add_argument("--policy", required=not reusable, type=Path)
    parser.add_argument("--profile", type=Profile, choices=list(Profile), default=None if reusable else Profile.OT_ASSESSMENT)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--fixture", type=Path, help="Use simulated or imported JSON evidence offline")
    source.add_argument("--live", action="store_true", help="Attempt only authorized TCP handshakes")
    parser.add_argument("--approve", action="store_true", help="Explicit consent for live observation")
    parser.add_argument("--port", type=int, action="append", required=not reusable, help="One TCP port; repeat to select more")
    parser.add_argument("--mode", type=Mode, choices=list(Mode), default=None if reusable else Mode.QUICK)
    parser.add_argument("--check", type=FollowUp, choices=list(FollowUp), action="append",
                        help="Select an offline follow-up in interactive mode; may be repeated")
    parser.add_argument("--identity-evidence", type=Path, help="Local imported identity evidence for this exact asset and IP")
    parser.add_argument("--pcap", type=Path, help="Analyze a classic PCAP locally without transmitting packets")
    parser.add_argument("--pcap-synthetic", action="store_true", help="Label this capture as synthetic")
    parser.add_argument("--diagnostic-export", type=Path, help="Target-bound manifest for a local OPC UA DI NodeSet2 export")
    parser.add_argument("--siemens-evidence", type=Path, action="append", help="Target-bound normalized Siemens identity JSON; repeat to compare sources")
    parser.add_argument("--siemens-advisories", type=Path, help="Local structured Siemens advisory catalog")
    parser.add_argument("--advisory-catalog", type=Path, help="Optional offline advisory JSON catalog")
    parser.add_argument("--evidence", type=Path, action="append", default=[], metavar="FILE",
                        help="Recognize a selected local evidence file (repeatable)")
    parser.add_argument("--evidence-simulated", action="store_true", help="Mark selected evidence files as simulated")
    parser.add_argument("--engineering-reference", type=Path,
                        help="Compare against a separate target-bound engineering CSV or diagnostic JSON")
    parser.add_argument("--evidence-bundle", type=Path, help="Local exact-target operational acquisition manifest")
    parser.add_argument("--inventory", metavar="FORMAT=PATH", action="append",
                        help="Import target-scoped Nmap XML, TShark fields, Zeek conn JSON or Suricata EVE (repeatable; prefix synthetic: for a lab recording)")
    parser.add_argument("--industrial-evidence", type=Path, action="append",
                        help="Target-bound normalized industrial evidence; repeat to compare sources")
    parser.add_argument("--industrial-catalog", type=Path, help="Local vendor-neutral advisory catalog")
    parser.add_argument("--events", action="store_true", help="Write JSON Lines progress events to stderr")
    parser.add_argument("--output-dir", type=Path, default=None if reusable else Path("data/reports"))


def _prompt_checks(observations, device) -> tuple[FollowUp, ...]:
    print("Observations: " + ", ".join(f"{row.port}/tcp {row.state}" for row in observations), file=sys.stderr)
    print(f"Declared device: {(device.family or 'unknown') if device else 'unknown'}", file=sys.stderr)
    options = list(FollowUp)
    for index, option in enumerate(options, start=1):
        print(f"{index}. {option.value}", file=sys.stderr)
    while True:
        try:
            answer = input("Select offline follow-ups (comma-separated numbers, Enter to skip): ")
        except EOFError:
            return ()
        if not answer.strip():
            return ()
        tokens = [item.strip() for item in answer.split(",")]
        indices = {str(index): option for index, option in enumerate(options, start=1)}
        if all(token in indices for token in tokens):
            return tuple(indices[token] for token in tokens)
        print("Please choose only the displayed options.", file=sys.stderr)


def run_target_command(args: Namespace) -> int:
    return run_request(TargetRequest(
        target=args.target, asset_id=args.asset_id, policy_path=args.policy, ports=tuple(args.port),
        profile=args.profile or Profile.OT_ASSESSMENT, mode=args.mode or Mode.QUICK,
        fixture=args.fixture, live=args.live, approved=args.approve,
        checks=tuple(args.check or ()), advisory_catalog=args.advisory_catalog,
        identity_evidence=args.identity_evidence,
        siemens_evidence=tuple(args.siemens_evidence or ()), siemens_advisories=args.siemens_advisories,
        capture=args.pcap, capture_synthetic=args.pcap_synthetic, diagnostic_export=args.diagnostic_export,
        industrial_evidence=tuple(args.industrial_evidence or ()), industrial_catalog=args.industrial_catalog, inventory=tuple(args.inventory or ()), evidence_bundle=args.evidence_bundle, evidence_files=tuple(args.evidence),
        evidence_simulated=args.evidence_simulated, engineering_reference=args.engineering_reference,
    ), output_dir=args.output_dir, events=args.events)


def run_request(request: TargetRequest, *, output_dir: Path, events: bool,
                output_format: str = "plain", modern: bool = False, store=None, parent: str | None = None) -> int:
    from .target_assessment import assess_target

    def emit(event):
        if events:
            print(json.dumps(asdict(event)), file=sys.stderr, flush=True)
        elif modern and output_format == "plain" and event.stage != "finished":
            print(event_text(event), file=sys.stderr, flush=True)

    interactive_terminal = (
        not request.checks and sys.stdin.isatty() and output_format == "plain" and (not events or not modern)
    )
    from .sessions import execute_session

    result = execute_session(
        assess_target, request, store, parent=parent, output_dir=output_dir, emit=emit,
        select_checks=_prompt_checks if interactive_terminal else None,
    )
    view = result_view(result)
    run = result.run
    if output_format == "json":
        print(json.dumps(view))
    elif run.report_path is None:
        if modern:
            print(f"Assessment {run.status} · {run.reason}", file=sys.stderr)
        else:
            print(json.dumps(asdict(run)), file=sys.stderr)
    else:
        if modern:
            print("OT Safe Assessment Agent")
            print(f"Target {request.target} · {request.profile.value} · authorized")
        print(f"Assessment {run.status} · {result.origin} · {request.mode}")
        if run.reason:
            print(f"Stop reason: {run.reason}")
        summary = assessment_summary(view["assessment_state"] or {}) if modern else []
        if modern and request.mode is Mode.QUICK:
            lines = summary + (reconciled_service_lines(view, limit=8) or service_lines(view))
        else:
            inventory = reconciled_service_lines(view)
            lines = (summary + (inventory or service_lines(view)) + operational_lines(view)
                     + ([] if inventory else inventory_lines(view)) + identification_lines(view)
                     + industrial_lines(view) + finding_lines(view) + siemens_lines(view))
        for line in lines + recommendation_lines(view):
            print(line)
        if modern:
            print("Confirmed vulnerability findings: 0")
        print("Unavailable: " + ", ".join(view["unavailable_capabilities"]))
        print(f"Report: {run.report_path}")
    if run.status is RunStatus.SUCCEEDED:
        return 0
    return 3 if run.status in {RunStatus.DENIED, RunStatus.UNAVAILABLE} else 1
