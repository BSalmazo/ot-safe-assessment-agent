"""Installed operator CLI. Optional UI modules are loaded only for tui."""
import argparse
from dataclasses import asdict, replace
from ipaddress import ip_address
import json
from pathlib import Path
import sys
import sqlite3

from .adaptive_state import Question
from .brain import explain_assessment
from .contracts import Profile
from .operator_config import (
    AcquisitionSource, ConfigError, RegisteredTarget, default_config_path, load_config, validate_preferences,
    validate_source, validate_target,
)
from .operator_reports import read_report, report_paths
from .target_cli import add_target_arguments, run_request
from .target_models import Mode, TargetRequest

COMMANDS = {"assess", "doctor", "dependencies", "config", "tui", "web", "reports", "inventory", "legacy", "research", "research-import", "sessions", "chat", "update", "rollback", "protocols", "lab"}


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="otsafe", description="Scoped OT inventory and defensive assessment")
    parser.add_argument("--config", type=Path, help="Local operator configuration JSON")
    parser.add_argument("--format", choices=("plain", "json"), help="Output format")
    commands = parser.add_subparsers(dest="command")
    assess = commands.add_parser("assess", help="Review and assess an IP or a previously registered target")
    add_target_arguments(assess, reusable=True)
    assess.add_argument("--tcp-port", type=int, help="Explicitly add one bounded active TCP connection")
    assess.add_argument("--advisories-online", action="store_true", help="Permit one public CVE record lookup by identifier")
    assess.add_argument("--allow-public", action="store_true", help="Opt in to the exact public IP for this run")
    assess.add_argument("--offline", action="store_true", help="Analyze target-bound industrial evidence without a connection")
    assess.add_argument("--link-session", metavar="SESSION", help="Link an offline file assessment to a completed session")
    assess.add_argument("--review", action="store_true", help="Show the proposed scope without running it")
    assess.add_argument("--format", choices=("plain", "json"), dest="assessment_format")
    research = commands.add_parser("research", help="Look up a public CVE in the local cache or an official feed")
    research.add_argument("cve")
    research.add_argument("--source", default="nvd")
    research.add_argument("--online", action="store_true", help="Allow this public advisory query")
    advisory = commands.add_parser("research-import", help="Import a local official CSAF document")
    advisory.add_argument("source")
    advisory.add_argument("file", type=Path)
    advisory.add_argument("--reference", required=True)
    sessions = commands.add_parser("sessions", help="Inspect or maintain local assessment sessions")
    actions = sessions.add_subparsers(dest="session_action", required=True)
    history = actions.add_parser("list")
    history.add_argument("--asset", default="")
    history.add_argument("--status")
    for action in ("show", "resume"):
        actions.add_parser(action).add_argument("session")
    compare = actions.add_parser("compare")
    compare.add_argument("first")
    compare.add_argument("second")
    prune = actions.add_parser("prune")
    prune.add_argument("--days", type=int, required=True)
    for action in ("backup", "restore"):
        actions.add_parser(action).add_argument("file", type=Path)
    chat = commands.add_parser("chat", help="Explain session evidence using the optional copilot")
    chat.add_argument("session")
    chat.add_argument("--topic", type=Question, choices=list(Question))
    chat.add_argument("--online-ai", action="store_true", help="Allow sanitized OpenAI egress for this conversation")
    update = commands.add_parser("update", help="Check or install a verified public release")
    update.add_argument("--channel", choices=("stable", "prerelease"))
    update.add_argument("--check", action="store_true", help="Show the available release without installing")
    update.add_argument("--yes", action="store_true", help="Explicitly approve installation")
    rollback = commands.add_parser("rollback", help="Restore the previous managed executable")
    rollback.add_argument("--yes", action="store_true", help="Explicitly approve rollback")
    commands.add_parser("protocols", help="Show industrial protocol capabilities and validation limits")
    lab = commands.add_parser("lab", help="Run an isolated simulator or compare recorded lab evidence")
    lab_actions = lab.add_subparsers(dest="lab_action", required=True)
    lab_actions.add_parser("list")
    run_lab = lab_actions.add_parser("run")
    run_lab.add_argument("adapter")
    run_lab.add_argument("--record-for", help="Label the exported loopback result for an owned private lab")
    run_lab.add_argument("--save", type=Path, help="Save the synthetic validation record to a new file")
    compare_lab = lab_actions.add_parser("compare")
    compare_lab.add_argument("manifest", type=Path)
    compare_lab.add_argument("evidence", type=Path)
    doctor = commands.add_parser("doctor", help="Inspect installed dependencies and feature availability")
    doctor.add_argument("--format", choices=("plain", "json"), dest="doctor_format")
    dependencies = commands.add_parser("dependencies", help="Check or manage reviewed optional packages")
    actions = dependencies.add_subparsers(dest="dependency_action", required=True)
    for action in ("check", "updates"):
        actions.add_parser(action).add_argument("--format", choices=("plain", "json"), dest="dependency_format")
    for action in ("recommended", "all", "install", "repair"):
        operation = actions.add_parser(action)
        if action in {"install", "repair"}:
            operation.add_argument("packages", nargs="*" if action == "repair" else "+")
        operation.add_argument("--system", action="store_true", help="Include system changes using Debian APT")
        operation.add_argument("--terminal-admin", action="store_true", help="Let sudo authenticate in this terminal")
        operation.add_argument("--yes", action="store_true", help="Explicitly approve package downloads and installation")
    commands.add_parser("tui", help="Open the terminal workbench")
    web = commands.add_parser("web", help="Run the local Web workbench")
    web.add_argument("--port", type=int, default=8765)
    reports = commands.add_parser("reports", help="List or read local reports")
    reports.add_argument("--export", choices=("json", "html", "csv"), help="Export the selected report to stdout")
    reports.add_argument("--show", metavar="FILENAME", help="Display a report from this directory")
    reports.add_argument("--explain", choices=list(Question), type=Question, help="Explain a typed evidence topic in the selected report")
    config = commands.add_parser("config", help="Set up or inspect local target authorization")
    actions = config.add_subparsers(dest="action")
    actions.add_parser("init")
    actions.add_parser("show")
    remove = actions.add_parser("remove", help="Revoke the registered target and its stored approval")
    remove.add_argument("name")
    add = actions.add_parser("add", help="Register one target and its exact TCP port set")
    add.add_argument("name")
    add.add_argument("ip")
    add.add_argument("--port", type=int, action="append", required=True)
    add.add_argument("--timeout-ms", type=int, default=3000)
    source = add.add_mutually_exclusive_group(required=True)
    source.add_argument("--fixture", type=Path)
    source.add_argument("--authorize-live", action="store_true", help="Persist approval for only this IP and port set")
    add.add_argument("--allow-public", action="store_true", help="Separate opt-in for this exact public IP")
    preferences = actions.add_parser("preferences")
    preferences.add_argument("--mode", choices=("quick", "full", "interactive"))
    preferences.add_argument("--output-format", choices=("plain", "json"))
    preferences.add_argument("--reports-dir")
    preferences.add_argument("--ai-model", help="Model preference only; does not enable provider calls")
    acquisition = actions.add_parser("source", help="Bind a passive acquisition source to one exact IP")
    acquisition.add_argument("ip")
    acquisition.add_argument("--interface", help="Approved local observation interface")
    acquisition.add_argument("--diagnostic", type=Path, help="Local vendor engineering export for this IP")
    acquisition.add_argument("--remove", action="store_true", help="Revoke this IP's acquisition source binding")
    return parser


def _config_command(args, path: Path) -> int:
    config = load_config(path, allow_missing=args.action in {"init", "add", "source"})
    if args.action == "init":
        if not path.exists():
            config.store()
        print(config.path)
    elif args.action == "add":
        if args.name in config.targets:
            raise ConfigError("Target already registered; edit its record explicitly.")
        registration = RegisteredTarget(
            args.ip, tuple(args.port), str(args.fixture.resolve()) if args.fixture else None,
            args.authorize_live, args.timeout_ms, args.allow_public,
        )
        target = validate_target(args.name, registration)
        if args.fixture and not args.fixture.is_file():
            raise ConfigError("Fixture file does not exist.")
        replace(config, targets=config.targets | {args.name: target}).store()
        print(f"Registered {args.name} · {'approved TCP only' if target.authorized_live else 'offline fixture'}")
    elif args.action == "remove":
        if args.name not in config.targets:
            raise ConfigError("Target is not registered.")
        replace(config, targets={name: target for name, target in config.targets.items() if name != args.name}).store()
        print("Target registration revoked.")
    elif args.action == "preferences":
        values = {key: getattr(args, key) for key in ("mode", "output_format", "reports_dir", "ai_model")
                  if getattr(args, key) is not None}
        replace(config, preferences=validate_preferences(replace(config.preferences, **values))).store()
        print(config.path)
    elif args.action == "source":
        try:
            ip = str(ip_address(args.ip))
        except ValueError as error:
            raise ConfigError("Acquisition sources require a literal IP.") from error
        if args.remove:
            if args.interface or args.diagnostic:
                raise ConfigError("Choose removal or a source binding.")
            if ip not in config.sources:
                raise ConfigError("No acquisition source is registered for this IP.")
            replace(config, sources={key: value for key, value in config.sources.items() if key != ip}).store_sources()
            print("Acquisition source binding revoked.")
        else:
            diagnostic = str(args.diagnostic.expanduser().absolute()) if args.diagnostic else None
            source = validate_source(ip, AcquisitionSource(args.interface, diagnostic))
            replace(config, sources=config.sources | {ip: source}).store_sources()
            print("Acquisition source bound. The assessment still requires scope approval.")
    else:
        print(json.dumps({
            "schema_version": 1,
            "preferences": asdict(config.preferences),
            "targets": {name: asdict(target) for name, target in config.targets.items()},
            **({"sources": {ip: asdict(source) for ip, source in config.sources.items()}} if config.sources else {}),
        }, indent=2))
    return 0


def _assess(args, path: Path) -> int:
    from .sessions import SessionStore

    if args.advisories_online and (args.offline or args.policy or args.asset_id or args.port or args.fixture or args.live or args.profile):
        raise ConfigError("Public advisory lookup is available from the reviewed IP-first workflow.")
    parent = None
    if args.link_session and (not args.offline or not args.evidence):
        raise ConfigError("Link an existing session using --offline and at least one --evidence file.")
    checks = tuple(args.check or ())
    if args.offline and (args.policy or args.asset_id or args.port or args.fixture or args.live or args.profile or args.allow_public):
        raise ConfigError("Use the offline shortcut with local evidence and a literal IP.")
    if args.offline and not (args.industrial_evidence or args.inventory or args.pcap or args.evidence_bundle or args.evidence):
        raise ConfigError("Supply --evidence FILE or an advanced evidence input for offline analysis.")
    if args.policy or args.asset_id or args.port or args.fixture or args.live or args.profile:
        if args.review:
            raise ConfigError("Scope preview is available for the IP-first workflow.")
        if not (args.policy and args.asset_id and args.port and (args.fixture is not None or args.live or args.pcap or args.diagnostic_export or args.industrial_evidence or args.inventory or args.evidence_bundle or args.evidence)):
            raise ConfigError("Explicit assessment needs --policy, --asset-id, --port and one evidence source or --live.")
        request = TargetRequest(
            args.target, args.asset_id, args.policy, tuple(args.port), args.profile or Profile.OT_ASSESSMENT,
            args.mode or Mode.QUICK, fixture=args.fixture, live=args.live, approved=args.approve,
            checks=checks, advisory_catalog=args.advisory_catalog, identity_evidence=args.identity_evidence,
            siemens_evidence=tuple(args.siemens_evidence or ()), siemens_advisories=args.siemens_advisories,
            capture=args.pcap, capture_synthetic=args.pcap_synthetic, diagnostic_export=args.diagnostic_export,
            industrial_evidence=tuple(args.industrial_evidence or ()), industrial_catalog=args.industrial_catalog, inventory=tuple(args.inventory or ()), evidence_bundle=args.evidence_bundle, evidence_files=tuple(args.evidence),
            evidence_simulated=args.evidence_simulated, engineering_reference=args.engineering_reference,
        )
        output_dir = args.output_dir or Path("data/reports")
        default_format = "plain"
    else:
        from .assessment_plan import describe, local_file_available, propose
        from .sessions import preview_saved_evidence

        config = load_config(path, allow_missing=True)
        if args.link_session:
            parent = SessionStore(config.sessions_path).get(args.link_session)
            if not (parent["result"] or {}).get("report_path"):
                raise ConfigError("Link evidence to a completed assessment with a report.")
        registered = args.target in config.targets or any(
            row.ip == args.target for row in config.targets.values()
        )
        try:
            has_source = str(ip_address(args.target)) in config.sources
        except ValueError:
            has_source = False
        if registered and args.mode not in {Mode.PASSIVE, Mode.LAB} and not (
            args.review or args.offline or (has_source and args.tcp_port is None)
        ):
            if args.allow_public or args.tcp_port is not None or args.advisories_online:
                raise ConfigError("Saved scopes cannot be expanded. Use the existing authorized scope.")
            request = config.request(args.target, args.mode, checks)
        else:
            plan = propose(args.target, args.mode or Mode(config.preferences.mode), port=args.tcp_port,
                           allow_public=args.allow_public, checks=checks, offline=args.offline,
                           public_advisories=args.advisories_online,
                           sources=config.sources, workspace=config.path.parent,
                           reviewed_evidence=preview_saved_evidence(config.sessions_path),
                           selected_evidence=(bool(args.inventory) or any(local_file_available(path) for path in (
                               *args.evidence, args.evidence_bundle, args.pcap, args.diagnostic_export,
                               *(args.industrial_evidence or ()), *(args.siemens_evidence or ()), args.identity_evidence,
                           ) if path)),
                           reuse_reviewed=not (args.evidence or args.inventory or args.evidence_bundle or args.pcap),
                           name=parent["alias"] if parent else None)
            if args.review:
                print(json.dumps(plan.summary) if (args.assessment_format or args.format) == "json" else describe(plan))
                return 0
            if (args.assessment_format or args.format or config.preferences.output_format) == "plain" and not args.events:
                print(describe(plan), file=sys.stderr)
            interactive = sys.stdin.isatty() and not args.events and (
                args.assessment_format or args.format or config.preferences.output_format) == "plain"
            if not (args.approve or (args.offline and not args.advisories_online) or interactive):
                plan.authorize(False)
            if not plan.summary["ready"]:
                if (args.assessment_format or args.format or config.preferences.output_format) == "json":
                    print(json.dumps({"status": "unavailable", "reason": "no_acquisition_available",
                                      "observations": [], "scope": plan.summary}))
                else:
                    print("Assessment unavailable. " + (plan.summary.get("coverage_preview")
                                                        or plan.summary.get("lab_guidance", "")), file=sys.stderr)
                return 3
            confirmed = args.approve or args.offline
            if not confirmed and sys.stdin.isatty() and not args.events and (args.assessment_format or args.format or config.preferences.output_format) == "plain":
                print("Type YES to authorize this exact scope: ", end="", file=sys.stderr, flush=True)
                confirmed = sys.stdin.readline().strip() == "YES"
            request = plan.authorize(confirmed)
        request = replace(request, advisory_catalog=args.advisory_catalog,
                          identity_evidence=args.identity_evidence, siemens_evidence=tuple(args.siemens_evidence or ()),
                          siemens_advisories=args.siemens_advisories, capture=args.pcap, capture_synthetic=args.pcap_synthetic,
                          diagnostic_export=args.diagnostic_export,
                          industrial_evidence=tuple(args.industrial_evidence or ()),
                          industrial_catalog=args.industrial_catalog, inventory=tuple(args.inventory or ()), evidence_bundle=args.evidence_bundle,
                          evidence_files=tuple(args.evidence), evidence_simulated=args.evidence_simulated,
                          engineering_reference=args.engineering_reference)
        output_dir = args.output_dir or config.reports_dir
        default_format = config.preferences.output_format
    store = SessionStore(config.sessions_path) if not args.policy else None
    return run_request(request, output_dir=output_dir, events=args.events, store=store, parent=args.link_session,
                       output_format=args.assessment_format or args.format or default_format, modern=True)


def _session_command(args, path: Path) -> int:
    from .copilot import Copilot, OpenAICopilot
    from .sessions import SessionStore, restore, session_state

    config = load_config(path, allow_missing=True)
    if args.command == "sessions" and args.session_action == "restore":
        restore(args.file, config.sessions_path)
        print(config.sessions_path)
        return 0
    store = SessionStore(config.sessions_path)
    if args.command == "chat":
        state = session_state(store.get(args.session))
        model = config.preferences.ai_model or "gpt-4o-mini"
        chat = Copilot(OpenAICopilot(approved=True, model=model) if args.online_ai else None)

        def ask(topic):
            previous = tuple(Question(row["topic"]) for row in store.conversation(args.session))
            answer = chat.ask(state, topic, previous)
            store.remember(args.session, answer)
            print(json.dumps(asdict(answer)) if args.format == "json" else answer.explanation)

        if args.topic:
            ask(args.topic)
        else:
            print("Topics: " + ", ".join(item.value for item in Question) + ". Enter to exit.")
            while True:
                try:
                    value = input("Topic> ").strip()
                except EOFError:
                    break
                if not value:
                    break
                try:
                    ask(Question(value))
                except ValueError:
                    print("Choose a listed topic.")
        return 0
    action = args.session_action
    if action == "resume":
        saved = store.get(args.session)
        request = config.request(saved["alias"], Mode.QUICK)
        return run_request(request, output_dir=config.reports_dir, events=False,
                           output_format=args.format or "plain", modern=True, store=store, parent=args.session)
    if action == "backup":
        store.backup(args.file)
        print(args.file)
        return 0
    if action == "list":
        result = store.list(args.asset, args.status)
    elif action == "show":
        result = store.get(args.session)
    elif action == "compare":
        result = store.compare(args.first, args.second)
    else:
        result = {"pruned": store.prune(args.days)}
    print(json.dumps(result, indent=2))
    return 0


def _normalize(argv: list[str]) -> list[str]:
    """Recognize a bare target after global option values."""
    index = 0
    while index < len(argv):
        arg = argv[index]
        if arg in {"--config", "--format"}:
            index += 2
        elif arg.startswith(("--config=", "--format=")):
            index += 1
        else:
            break
    if index < len(argv) and not argv[index].startswith("-"):
        token = argv[index]
        # Preserve the common legacy asset alias "lab" when no lab action is given.
        lab_action = argv[index + 1] if index + 1 < len(argv) else None
        if token not in COMMANDS or (token == "lab" and lab_action not in {"list", "run", "compare", "-h", "--help"}):
            return [*argv[:index], "assess", *argv[index:]]
    return argv


def _confirm_update(args, prompt):
    if args.yes:
        return True
    if sys.stdin.isatty():
        print(f"{prompt} Type YES to continue: ", end="", flush=True)
        return sys.stdin.readline().strip() == "YES"
    return False


def _dependency_command(args):
    from .dependencies import (AdministratorAuthenticationRequired, DependencyError, describe, inspect, install,
                               package_log, select, terminal_install_command)
    from .updates import UpdateError
    import subprocess

    action = args.dependency_action
    try:
        if action in {"check", "updates"}:
            rows = inspect(updates=action == "updates")
            print(json.dumps(rows, indent=2) if (args.dependency_format or args.format) == "json" else describe(rows))
            return 0
        names = select("selected" if action == "install" else action, getattr(args, "packages", ()),
                       allow_system=args.system)
        if not names:
            print("No missing or incompatible packages in the selected tier.")
            return 0
        source = "PyPI and official Debian repositories, with administrator privileges where needed" if args.system else "PyPI"
        print(f"Packages: {', '.join(names)}. Source: {source}.")
        if not _confirm_update(args, "Download and apply these dependency changes?"):
            print("Dependency changes declined. No downloads or installations started.", file=sys.stderr)
            return 3
        with package_log(print) as emit:
            install(names, approved=True, system=args.system, repair=action == "repair",
                    terminal_admin=args.terminal_admin, emit=emit)
    except AdministratorAuthenticationRequired as error:
        print(f"Dependencies: {error} In a terminal, run:\n{terminal_install_command(names, repair=action == 'repair')}",
              file=sys.stderr)
        return 1
    except (DependencyError, UpdateError, OSError, subprocess.SubprocessError) as error:
        print(f"Dependencies: {error}", file=sys.stderr)
        return 1
    return 0


def _update_command(args):
    from .updates import (
        UpdateError, compatibility, check_release, installed_version, install_release, rollback,
    )
    from urllib.error import URLError
    import tarfile

    try:
        if args.command == "rollback":
            if not _confirm_update(args, "Restore the previous managed executable?"):
                print("Rollback declined.")
                return 0 if sys.stdin.isatty() else 3
            rollback()
            print("Previous version restored. Operator data preserved.")
            return 0
        version = installed_version()
        print(f"Installed {version} · {compatibility()}")
        release = check_release(version, args.channel)
        if not release:
            print("No newer release in this channel.")
            return 0
        print(f"Available {release.tag}\n\n{release.notes}")
        if args.check:
            return 0
        if not _confirm_update(args, f"Install {release.tag}?"):
            print("Update declined. The installed version is still active.")
            return 0 if sys.stdin.isatty() else 3

        def progress(received, total):
            print(f"\rDownloading {received / total:.0%}", end="\n" if received == total else "",
                  flush=True, file=sys.stderr)

        install_release(release, progress=progress, phase=lambda message: print(message, file=sys.stderr))
        print(f"Installed {release.tag}. Run otsafe to open the updated workbench.")
        return 0
    except UpdateError as error:
        print(str(error), file=sys.stderr)
    except (OSError, URLError, ValueError, tarfile.TarError):
        print("Update unavailable. Check network connectivity, available space, or release integrity.",
              file=sys.stderr)
    return 3


def main(argv: list[str] | None = None) -> int:
    values = list(sys.argv[1:] if argv is None else argv)
    if values and values[0] in {"inventory", "legacy"}:
        from .cli import main as legacy_main

        return legacy_main(values)
    parser = _parser()
    args = parser.parse_args(_normalize(values))
    path = args.config or default_config_path()
    try:
        if args.command == "dependencies":
            return _dependency_command(args)
        if args.command in {"update", "rollback"}:
            return _update_command(args)
        if args.command in {"protocols", "lab"}:
            from .industrial import capability_matrix
            from .industrial_lab import list_adapters, run_lab, compare_recordings, save_record

            if args.command == "protocols":
                response = capability_matrix()
            elif args.lab_action == "list":
                response = list_adapters()
            elif args.lab_action == "compare":
                response = compare_recordings(args.manifest, args.evidence)
            else:
                response = run_lab(args.adapter, record_for=args.record_for)
                if args.save and response["result"] == "passed":
                    save_record(args.save, response)
            print(json.dumps(response, indent=2))
            return 1 if isinstance(response, dict) and response.get("result") == "mismatch" else 0
        if args.command in {"sessions", "chat"}:
            return _session_command(args, path)
        if args.command in {"research", "research-import"}:
            from .research_connectors import ResearchEngine, ResearchSource

            engine = ResearchEngine(path.expanduser().absolute().parent / "research-cache")
            source = ResearchSource(args.source)
            response = (engine.lookup(source, args.cve, online=args.online) if args.command == "research"
                        else engine.import_csaf(source, args.file, args.reference))
            print(json.dumps(response, indent=2))
            return 0
        if args.command == "doctor":
            from .diagnostics import dependency_status, describe_dependencies

            status = dependency_status()
            print(json.dumps(status, indent=2) if (args.doctor_format or args.format) == "json" else
                  describe_dependencies(status))
            return 0 if status["features"]["offline_inventory"]["status"] == "available" else 1
        if args.command == "assess":
            return _assess(args, path)
        if args.command == "config":
            return _config_command(args, path)
        if args.command == "tui" or (args.command is None and sys.stdin.isatty() and sys.stdout.isatty()):
            from .ui import run_ui

            return run_ui(path)
        if args.command == "web":
            from .web import serve

            if not 0 <= args.port <= 65535:
                raise ConfigError("Port must be between 0 and 65535.")
            serve(path, args.port)
            return 0
        if args.command == "reports":
            directory = load_config(path, allow_missing=True).reports_dir
            reports = report_paths(directory)
            if (args.explain or args.export) and not args.show:
                raise ConfigError("--explain or --export requires --show FILENAME.")
            if args.show:
                report = next((item for item in reports if item.name == args.show), None)
                if report is None:
                    raise ConfigError("Report not found in the configured report directory.")
                data = read_report(report)
                if args.export and args.explain:
                    raise ConfigError("Choose either --explain or --export.")
                if args.export:
                    from .report_exports import export_report

                    _, output = export_report(data, args.export)
                    sys.stdout.write(output.decode() + ("\n" if not output.endswith(b"\n") else ""))
                elif args.explain:
                    state = data.get("assessment_state")
                    if state is None:
                        raise ConfigError("This report predates adaptive assessment state.")
                    answer = explain_assessment(state, args.explain)
                    print(json.dumps({"question": args.explain, "answer": answer}) if args.format == "json" else answer)
                else:
                    print(json.dumps(data, indent=2))
            elif args.format == "json":
                print(json.dumps([item.name for item in reports]))
            else:
                print("\n".join(item.name for item in reports) or "No saved reports.")
            return 0
        print("OT Safe Assessment Agent")
        print("Start with: otsafe assess IP --review")
        parser.print_help()
        return 0
    except (ConfigError, OSError, ValueError, RecursionError, sqlite3.Error) as error:
        reason = str(error) if isinstance(error, ConfigError) else "Could not read the requested local file."
        if args.format == "json" or getattr(args, "assessment_format", None) == "json":
            print(json.dumps({"status": "blocked", "reason": reason}))
        else:
            print(f"Blocked · {reason}", file=sys.stderr)
        return 3
