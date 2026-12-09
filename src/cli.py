"""Command-line presentation for the offline application."""
import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sys

from .application import assess_inventory
from .capabilities import LEGACY_CAPABILITIES, LegacyFeature
from .diagnostics import dependency_status
from .contracts import AssessmentRun, RunStatus
from .target_cli import add_target_arguments, run_target_command


def _output(run: AssessmentRun) -> int:
    if run.status is RunStatus.SUCCEEDED:
        print(run.report_path)
        return 0
    print(json.dumps(asdict(run)), file=sys.stderr)
    return 3 if run.status is RunStatus.DENIED else 1


def _inventory_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--assets", required=True)
    parser.add_argument("--policy", required=True)
    parser.add_argument("--output-dir", type=Path, default=Path("data/reports"))
    parser.add_argument("--active-approved", action="store_true", help="Approve the offline banner simulation")
    parser.add_argument("--try-active-check", action="store_true", help="Run the offline banner simulation")
    for option in ("--run-proof", "--capture-flags", "--run-objectives"):
        parser.add_argument(option, action="store_true", help="Temporarily unavailable legacy operation")


def _inventory(args: argparse.Namespace) -> int:
    for requested, feature in (
        (args.run_proof, LegacyFeature.LAB_PROOF),
        (args.capture_flags, LegacyFeature.LAB_FLAGS),
        (args.run_objectives, LegacyFeature.LAB_OBJECTIVES),
    ):
        if requested:
            return _unavailable(feature)
    return _output(assess_inventory(
        args.assets, args.policy, output_dir=args.output_dir,
        simulate_banner=args.try_active_check, approved=args.active_approved,
    ))


def _unavailable(feature: LegacyFeature) -> int:
    details = LEGACY_CAPABILITIES[feature]
    run = AssessmentRun(status=RunStatus.UNAVAILABLE, reason=details.reason)
    print(json.dumps(asdict(run) | asdict(details) | {"feature": feature.value}), file=sys.stderr)
    return 3


def inventory_main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline OT inventory assessment")
    _inventory_arguments(parser)
    return _inventory(parser.parse_args(argv))


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    parser = argparse.ArgumentParser(description="OT Safe Assessment Agent")
    commands = parser.add_subparsers(dest="command", required=True)
    _inventory_arguments(commands.add_parser("inventory", help="Assess a local inventory fixture"))
    add_target_arguments(commands.add_parser("assess", help="Assess one authorized target using a fixture or TCP handshakes"))
    commands.add_parser("doctor", help="Report available dependencies without installing packages")
    legacy = commands.add_parser("legacy", help="Explain availability of a legacy feature")
    legacy.add_argument("feature", type=LegacyFeature, choices=list(LegacyFeature))
    if args and not args[0].startswith("-") and args[0] not in {"inventory", "assess", "doctor", "legacy"}:
        # Legacy target syntax is recognized only to return a structured denial.
        feature = LegacyFeature.BRAIN_CHAT if "--chat" in args[1:] else LegacyFeature.TARGET_ASSESSMENT
        return _unavailable(feature)
    parsed = parser.parse_args(args)
    if parsed.command == "doctor":
        status = dependency_status()
        print(json.dumps(status, indent=2))
        return 0 if status["features"]["offline_inventory"]["status"] == "available" else 1
    if parsed.command == "assess":
        return run_target_command(parsed)
    if parsed.command == "legacy":
        return _unavailable(parsed.feature)
    return _inventory(parsed)
