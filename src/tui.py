"""Textual adapter. It consumes requests, events and results from the shared engine."""
from dataclasses import replace
import json
from pathlib import Path
import sqlite3
from threading import Event

from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Grid, Horizontal, VerticalScroll
from textual.widgets import (
    Button, Checkbox, Collapsible, Footer, Header, Input, ProgressBar, Select, Static, TabbedContent, TabPane,
)

from .assessment_plan import describe, propose
from .adaptive_state import Question
from .brain import explain_assessment
from .copilot import Copilot
from .diagnostics import dependency_status
from .operator_config import ConfigError, RegisteredTarget, load_config, validate_target
from .sessions import SessionStore, execute_session, session_state
from .operator_reports import read_report, report_paths
from .presentation import (
    event_text, finding_lines, identification_lines, recommendation_lines, result_view, service_lines, siemens_lines,
)
from .research_connectors import ResearchEngine, ResearchSource
from .updates import check_release, installed_version, verified_upgrade_command
from .target_assessment import assess_target
from .target_models import FollowUp, Mode


MENU = (
    ("New Assessment", "new"), ("Resume Assessment", "resume"), ("Assessment History", "history"),
    ("Asset Intelligence", "assets"), ("Security Research", "research"), ("Intelligence Copilot", "copilot"),
    ("Reports", "reports"), ("Settings", "config"), ("System Diagnostics", "doctor"),
    ("Updates", "updates"), ("Exit", "exit"),
)
WORKSPACE = (
    ("Status and progress", "progress"), ("Network and services", "services"), ("Findings and provenance", "findings"),
    ("Device and firmware", "siemens"), ("Advisories and research", "research"),
    ("Defensive follow-ups and decisions", "recommendations"), ("Intelligence Copilot", "copilot"),
    ("Reports", "reports"),
)
LOCAL_ERRORS = (ValueError, OSError, sqlite3.Error)


class OperatorApp(App):
    TITLE = "OT Safe Assessment Agent"
    SUB_TITLE = "Operator workbench"
    BINDINGS = [
        Binding("escape", "screen_tab('dashboard')", "Main menu", priority=True),
        Binding("ctrl+n", "screen_tab('new')", "New", priority=True),
        Binding("ctrl+p", "screen_tab('progress')", "Progress", priority=True),
        Binding("ctrl+r", "screen_tab('reports')", "Reports", priority=True),
        Binding("ctrl+g", "screen_tab('config')", "Configuration", priority=True),
        Binding("f6", "diagnostics", "Diagnostics", priority=True),
        Binding("ctrl+x", "cancel_assessment", "Cancel run", priority=True),
    ]
    CSS = """
    Screen { background: $surface; }
    TabbedContent > ContentTabs { display: none; }
    TabPane { padding: 1 2; }
    #workspace-nav { height: 3; }
    #workspace-view { width: 1fr; }
    #workspace-context { width: 1fr; padding: 0 2; height: 2; color: $accent; }
    #menu { grid-size: 2; grid-columns: 1fr 1fr; grid-rows: 3; grid-gutter: 0 2; height: auto; }
    #menu Button { width: 100%; margin: 0; }
    .actions { height: 4; }
    .actions Button { margin-right: 1; }
    #new-state { height: auto; }
    Collapsible { padding: 0; }
    #new-fields { height: 1fr; }
    #chat-answer, #update-data, #asset-overview { height: auto; }

    VerticalScroll { height: 1fr; }
    Input, Select, Checkbox, ProgressBar { margin: 0 0 1 0; }
    Button { margin: 0 0 1 0; }
    .section { text-style: bold; color: $accent; margin: 0 0 1 0; }
    .status { color: $text-muted; margin: 0 0 1 0; }
    """

    def __init__(self, path: Path):
        super().__init__()
        self.config_path = path
        self.cancelled = Event()
        self.running = False
        self.last_result = None
        self.reviewed = None
        self.session_id = None
        self.current_state = None
        self.current_target = ""
        self.available_release = None

    def compose(self) -> ComposeResult:
        yield Header()
        with Horizontal(id="workspace-nav"):
            yield Static("No assessment open · Esc for main menu", id="workspace-context", markup=False)
            yield Select(WORKSPACE, prompt="Assessment workspace", id="workspace-view")
        with TabbedContent(initial="dashboard"):
            with TabPane("Main menu", id="dashboard"):
                with VerticalScroll():
                    yield Static("Operator workbench", classes="section")
                    yield Static("Choose a task with Tab and Enter. During a run, select any workspace view.", classes="status")
                    with Grid(id="menu"):
                        for label, page in MENU:
                            yield Button(label, id=f"menu-{page}", variant="primary" if page == "new" else "default")
                    yield Static("", id="dashboard-state", markup=False)
            with TabPane("New Assessment", id="new"):
                yield Static("New Assessment", classes="section")
                with VerticalScroll(id="new-fields"):
                    yield Static("Enter the IP you are authorized to assess. Review the exact limits before starting.", classes="status")
                    yield Input(placeholder="Target IP address", id="target-ip")
                    with Collapsible(title="Advanced options and saved scopes"):
                        yield Input(value="102", placeholder="TCP port", id="target-port")
                        yield Select([], prompt="Or select a saved authorized target", id="target")
                        yield Select([(mode.value.title(), mode.value) for mode in Mode], value="full", id="mode")
                        yield Checkbox("Interactive follow-up · firmware advisories", value=True, id="firmware")
                        yield Checkbox("Interactive follow-up · configuration review", id="review")
                        yield Input(placeholder="Optional imported identity JSON", id="identity-evidence")
                        yield Input(placeholder="Optional Siemens evidence JSON", id="siemens-evidence")
                        yield Input(placeholder="Optional Siemens advisory JSON", id="siemens-advisories")
                        yield Input(placeholder="Optional general advisory catalog", id="advisory-catalog")
                        yield Input(placeholder="Optional local PCAP", id="pcap")
                        yield Checkbox("Label PCAP as synthetic", id="pcap-synthetic")
                        yield Input(placeholder="Optional OPC UA DI diagnostic manifest", id="diagnostic-export")
                    yield Static("", id="new-state", markup=False)
                with Horizontal(classes="actions"):
                    yield Button("Review scope", id="review-scope", variant="primary")
                    yield Button("Start assessment", id="start", disabled=True)
                    yield Button("Decline", id="decline-scope", disabled=True)
            with TabPane("Resume Assessment", id="resume"):
                yield Static("Resume Assessment", classes="section")
                yield Static("Open a saved assessment in the workspace. Review saved scope again in New Assessment before any new target activity.", classes="status")
                yield Select([], prompt="Select a saved session", id="resume-select")
                yield Button("Open saved workspace", id="resume-session", variant="primary")
                yield Static("", id="resume-state", markup=False)
            with TabPane("Assessment History", id="history"):
                with VerticalScroll():
                    yield Static("Assessment History", classes="section")
                    yield Static("No saved assessments.", id="history-data", markup=False)
            with TabPane("Asset Intelligence", id="assets"):
                with VerticalScroll():
                    yield Static("Asset Intelligence", classes="section")
                    yield Static("Automatically recorded assets and saved scopes.", classes="status")
                    yield Static("No assessment assets yet.", id="asset-overview", markup=False)
                    yield Button("Open device evidence", id="open-device")
            with TabPane("Progress", id="progress"):
                yield Static("Assessment progress", classes="section")
                yield Static("No active run", id="progress-state", markup=False)
                yield ProgressBar(total=1, show_eta=False, id="progress-bar")
                yield Button("Stop after current operation", id="cancel", disabled=True)
            with TabPane("Services", id="services"):
                with VerticalScroll():
                    yield Static("Observed services", classes="section")
                    yield Static("No observations yet.", id="services-data", markup=False)
            with TabPane("Findings", id="findings"):
                with VerticalScroll():
                    yield Static("Findings and evidence", classes="section")
                    yield Static("No evidence yet.", id="findings-data", markup=False)
            with TabPane("Siemens", id="siemens"):
                with VerticalScroll():
                    yield Static("Siemens device intelligence", classes="section")
                    yield Static("No Siemens evidence yet.", id="siemens-data", markup=False)
            with TabPane("Follow-ups", id="recommendations"):
                with VerticalScroll():
                    yield Static("Defensive recommendations", classes="section")
                    yield Static("No recommendations yet.", id="recommendations-data", markup=False)
                yield Select([], prompt="Select a recommendation", id="decision-code")
                yield Static("Decisions apply to manual defensive review. They grant no operational authority.", classes="status")
                with Horizontal(classes="actions"):
                    yield Button("Approve manual review", id="approve-check")
                    yield Button("Reject", id="reject-check")
                yield Static("", id="decision-data", markup=False)
            with TabPane("Reports", id="reports"):
                yield Select([], prompt="Select a previous report", id="report-select")
                with Horizontal(classes="actions"):
                    yield Button("Refresh reports", id="refresh")
                    yield Button("Open current report", id="current-report")
                    yield Button("View evidence snapshot", id="partial-report")
                with VerticalScroll():
                    yield Static("No report selected.", id="report-data", markup=False)
            with TabPane("Config", id="config"):
                with VerticalScroll():
                    yield Static("Register an authorized target", classes="section")
                    yield Static("", id="config-path", markup=False)
                    yield Input(placeholder="Asset name (fixture asset_id)", id="asset-name")
                    yield Input(placeholder="Literal IP", id="asset-ip")
                    yield Input(placeholder="Exact ports, comma-separated", id="asset-ports")
                    yield Input(placeholder="Offline fixture path", id="asset-fixture")
                    yield Input(value="3000", placeholder="Budget in milliseconds", id="asset-timeout")
                    yield Checkbox("Authorize live TCP for this exact IP and ports", id="asset-live")
                    yield Checkbox("Allow this exact public IP", id="asset-public")
                    yield Button("Save target", id="save", variant="primary")
                    yield Static("", id="config-state", markup=False)
            with TabPane("Copilot", id="copilot"):
                yield Static("Evidence-grounded copilot", classes="section")
                yield Select([(item.value, item.value) for item in Question], value=Question.IDENTITY.value, id="chat-topic")
                yield Button("Explain current session", id="ask")
                with VerticalScroll():
                    yield Static("Run or resume an assessment for local explanations. No API key is required.", id="chat-answer", markup=False)
            with TabPane("Security Research", id="research"):
                yield Static("Security Research", classes="section")
                yield Static("Use a public CVE identifier. Network access is optional and receives only that identifier.", classes="status")
                yield Input(placeholder="CVE identifier", id="research-id")
                yield Select([(source.value, source.value) for source in ResearchSource], value=ResearchSource.NVD.value,
                             id="research-source")
                with Horizontal(classes="actions"):
                    yield Button("Check cached research", id="research-cache")
                    yield Button("Query official feed", id="research-online")
                with VerticalScroll():
                    yield Static("No advisory query yet.", id="research-data", markup=False)
            with TabPane("Updates", id="updates"):
                yield Static("Updates", classes="section")
                yield Static(f"Installed version · {installed_version()}", classes="status")
                yield Static("Checking contacts the public GitHub release feed. You can review the release before deciding whether to install it.", classes="status")
                with Horizontal(classes="actions"):
                    yield Button("Check GitHub", id="check-updates")
                    yield Button("Approve and show verified command", id="prepare-update", disabled=True)
                with VerticalScroll():
                    yield Static("No update check requested.", id="update-data", markup=False)
            with TabPane("Doctor", id="doctor"):
                with VerticalScroll():
                    yield Static("Dependency diagnostics", classes="section")
                    yield Static("Open this tab to inspect dependencies.", id="doctor-data", markup=False)
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#config-path", Static).update(str(self.config_path))
        self.refresh_targets()
        self.refresh_reports()
        self.query_one("#menu-new").focus()

    def action_screen_tab(self, tab: str) -> None:
        tabs = self.query_one(TabbedContent)
        self.query_one("#workspace-view").focus()
        tabs.active = tab
        focus = {
            "dashboard": "#menu-new", "new": "#target-ip", "resume": "#resume-select",
            "copilot": "#chat-topic", "reports": "#report-select", "research": "#research-id",
            "updates": "#check-updates", "config": "#asset-name",
        }.get(tab, "#workspace-view")
        self.call_after_refresh(self.query_one(focus).focus)

    def action_diagnostics(self) -> None:
        self.action_screen_tab("doctor")

    def on_tabbed_content_tab_activated(self, event: TabbedContent.TabActivated) -> None:
        if event.pane.id in {"resume", "history", "assets"}:
            self.refresh_history()
        if event.pane.id == "doctor":
            self.query_one("#doctor-data", Static).update(json.dumps(dependency_status(), indent=2))

    def refresh_targets(self) -> None:
        selector = self.query_one("#target", Select)
        selection = selector.value
        try:
            config = load_config(self.config_path, allow_missing=True)
            selector.set_options([(f"{name} · {target.ip}", name) for name, target in config.targets.items()])
            if selection in config.targets:
                selector.value = selection
            self.query_one("#mode", Select).value = config.preferences.mode if config.targets else Mode.FULL.value
            message = f"{len(config.targets)} registered target(s)."
            if not config.targets:
                message += " Enter an IP in New assessment to review its scope."
        except ConfigError as error:
            selector.set_options([])
            message = str(error)
        self.query_one("#dashboard-state", Static).update(message)

    def refresh_reports(self) -> None:
        try:
            directory = load_config(self.config_path, allow_missing=True).reports_dir
            paths = report_paths(directory)
        except (ConfigError, OSError):
            paths = []
        self.query_one("#report-select", Select).set_options([(path.name, str(path)) for path in paths])
        if not paths:
            self.query_one("#report-data", Static).update("No saved reports in the configured directory.")

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id in {"target", "mode"}:
            self.sync_start_button()
        if event.value is Select.BLANK:
            return
        if event.select.id == "workspace-view":
            self.action_screen_tab(event.value)
            event.select.clear()
            return
        if event.select.id != "report-select":
            return
        try:
            report = read_report(Path(event.value))
            preview = json.dumps(report, indent=2)[:20_000]
        except (OSError, ValueError, RecursionError):
            preview = "Unable to read this report."
        self.query_one("#report-data", Static).update(preview)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        choice = event.button.id
        if choice.startswith("menu-"):
            page = choice.removeprefix("menu-")
            if page == "exit":
                if self.running:
                    self.notify("Stop the assessment and wait for its result before exiting.", severity="warning")
                else:
                    self.exit()
            else:
                self.action_screen_tab(page)
        elif choice == "open-device":
            self.action_screen_tab("siemens")
        elif choice == "resume-session":
            self.resume_session()
        elif choice == "decline-scope":
            self.reviewed = None
            self.sync_start_button()
            self.query_one("#new-state", Static).update("Authorization declined. No target activity was started.")
        elif choice in {"approve-check", "reject-check"}:
            self.record_decision(choice == "approve-check")
        elif choice in {"research-cache", "research-online"}:
            identifier = self.query_one("#research-id", Input).value
            source = ResearchSource(self.query_one("#research-source", Select).value)
            self.lookup_advisory(source, identifier, choice == "research-online")
        elif choice in {"check-updates", "prepare-update"}:
            self.update_release(choice == "prepare-update")
        elif choice in {"current-report", "partial-report"}:
            self.open_current_report(snapshot_only=choice == "partial-report")
        elif choice == "review-scope":
            self.review_scope()
        elif choice == "start":
            self.start_assessment()
        elif choice == "cancel":
            self.action_cancel_assessment()
        elif choice == "refresh":
            self.refresh_reports()
        elif choice == "save":
            self.save_target()
        elif choice == "ask":
            self.ask_copilot()

    def _store(self):
        return SessionStore(load_config(self.config_path, allow_missing=True).sessions_path)

    def refresh_history(self):
        try:
            config = load_config(self.config_path, allow_missing=True)
            store = self._store() if config.sessions_path.is_file() else None
            rows = store.list() if store else []
            assets = store.assets() if store else []
            self.query_one("#resume-select", Select).set_options([
                (f"{row['started_at'][:19]} · {row['alias']} · {row['status']}", row["id"]) for row in rows
            ])
            self.query_one("#history-data", Static).update("\n".join(
                f"{row['started_at'][:19]} · {row['alias']} · {row['status']} · {row['id']}" for row in rows
            ) or "No saved assessments.")
            lines = [f"{row['alias']} · {row['sessions']} assessment(s)" for row in assets]
            lines.extend(f"{name} · {target.ip} · saved scope" for name, target in config.targets.items())
            self.query_one("#asset-overview", Static).update("\n".join(lines) or "No assessment assets yet.")
        except LOCAL_ERRORS:
            self.query_one("#history-data", Static).update("Assessment history is unavailable.")

    def resume_session(self):
        status = self.query_one("#resume-state", Static)
        if self.running:
            status.update("The current run is still active. Wait for it to finish before opening another session.")
            return
        try:
            selected = self.query_one("#resume-select", Select).value
            record = self._store().get(selected)
            self.session_id = selected
            self.current_target = record["alias"]
            self.current_state = session_state(record)
            self.last_result = None
            self.query_one("#progress-bar", ProgressBar).update(progress=0)
            self.render_result(record["result"])
            self.show_context(record["status"])
            self.query_one("#progress-state", Static).update(
                f"Saved session · {record['status']} · {record['alias']}. No new activity started."
            )
            self.action_screen_tab("progress")
        except LOCAL_ERRORS:
            status.update("Select an available saved session.")

    def record_decision(self, approved):
        status = self.query_one("#decision-data", Static)
        try:
            code = self.query_one("#decision-code", Select).value
            self._store().decide(self.session_id, code, approved)
            self.display_decisions()
        except LOCAL_ERRORS:
            status.update("Select a recommendation from a completed assessment.")

    def display_decisions(self):
        status = self.query_one("#decision-data", Static)
        try:
            decisions = self._store().decisions(self.session_id) if self.session_id else {}
            status.update("\n".join(
                f"{code} · {'manual review approved' if approved else 'rejected'}"
                for code, approved in decisions.items()
            ) or "No decisions recorded.")
        except LOCAL_ERRORS:
            status.update("Decisions are unavailable.")

    def open_current_report(self, *, snapshot_only=False):
        status = self.query_one("#report-data", Static)
        if not snapshot_only and self.session_id and not self.running:
            try:
                view = self._store().get(self.session_id)["result"] or {}
                filename = view.get("report_path")
                if filename:
                    config = load_config(self.config_path, allow_missing=True)
                    path = next(p for p in report_paths(config.reports_dir) if p.name == filename)
                    status.update(json.dumps(read_report(path), indent=2)[:20_000])
                    return
            except LOCAL_ERRORS + (StopIteration,):
                status.update("The saved report is unavailable.")
                return
        if self.current_state is not None:
            status.update("Current evidence snapshot\n" + json.dumps(self.current_state, indent=2)[:20_000])
        else:
            status.update("Run or resume an assessment to view its report.")

    @work(thread=True, exclusive=True, group="research", exit_on_error=False)
    def lookup_advisory(self, source, identifier, online):
        output = self.query_one("#research-data", Static)
        self.call_from_thread(output.update, "Looking up advisory metadata…")
        try:
            config = load_config(self.config_path, allow_missing=True)
            data = ResearchEngine(config.path.parent / "research-cache").lookup(source, identifier, online=online)
            message = json.dumps(data, indent=2)
        except LOCAL_ERRORS:
            message = "Research is unavailable. Check the CVE identifier, selected source and connectivity."
        self.call_from_thread(output.update, message)

    @work(thread=True, exclusive=True, group="updates", exit_on_error=False)
    def update_release(self, prepare):
        status = self.query_one("#update-data", Static)
        approve = self.query_one("#prepare-update", Button)
        self.call_from_thread(status.update, "Checking official GitHub release data…")
        self.call_from_thread(setattr, approve, "disabled", True)
        try:
            if prepare and self.available_release:
                message = (
                    "Run this command from your shell when ready. It checks SHA-256 before extraction and uses the managed installer.\n\n"
                    + verified_upgrade_command(self.available_release)
                )
            else:
                self.available_release = check_release(installed_version())
                release = self.available_release
                message = f"Available version · {release.tag}\n\n{release.notes}" if release else "No newer compatible release found."
        except (ValueError, OSError, KeyError, TypeError):
            message = "Could not verify the public release information. Check connectivity and retry."
        self.call_from_thread(status.update, message)
        self.call_from_thread(setattr, approve, "disabled", self.available_release is None)

    def ask_copilot(self) -> None:
        widget = self.query_one("#chat-answer", Static)
        if self.current_state is None or self.session_id is None:
            widget.update("Run an assessment first.")
            return
        try:
            identifier = self.session_id
            store = self._store()
            previous = tuple(Question(row["topic"]) for row in store.conversation(identifier))
            answer = Copilot().ask(self.current_state,
                                   Question(self.query_one("#chat-topic", Select).value), previous)
            store.remember(identifier, answer)
            details = ["Evidence references: " + ", ".join(map(str, answer.evidence_ids))] if answer.evidence_ids else []
            if answer.follow_up:
                details.append("Defensive follow-ups: " + ", ".join(answer.follow_up))
            widget.update("\n\n".join((answer.explanation, *details)))
        except LOCAL_ERRORS:
            widget.update("The local session is unavailable.")

    def save_target(self) -> None:
        message = self.query_one("#config-state", Static)

        def value(field: str) -> str:
            return self.query_one(f"#asset-{field}", Input).value.strip()

        try:
            config = load_config(self.config_path, allow_missing=True)
            name = value("name")
            if name in config.targets:
                raise ConfigError("Target already registered; edit its record explicitly.")
            fixture = Path(value("fixture")).expanduser().resolve() if value("fixture") else None
            if fixture is not None and not fixture.is_file():
                raise ConfigError("Fixture file does not exist.")
            registration = RegisteredTarget(
                value("ip"), tuple(int(port.strip()) for port in value("ports").split(",")),
                str(fixture) if fixture is not None else None,
                self.query_one("#asset-live", Checkbox).value, int(value("timeout")),
                self.query_one("#asset-public", Checkbox).value,
            )
            target = validate_target(name, registration)
            replace(config, targets=config.targets | {name: target}).store()
            message.update(f"Registered {name}.")
            self.refresh_targets()
            self.query_one("#target", Select).value = name
        except (ConfigError, ValueError) as error:
            message.update(str(error) if isinstance(error, ConfigError) else "Ports and budget must be integers.")

    def _ip_fields(self):
        return (
            self.query_one("#target-ip", Input).value.strip(),
            self.query_one("#target-port", Input).value.strip(),
            Mode(self.query_one("#mode", Select).value),
            self.query_one("#firmware", Checkbox).value,
            self.query_one("#review", Checkbox).value,
        )

    def review_scope(self) -> None:
        status = self.query_one("#new-state", Static)
        self.reviewed = None
        try:
            ip, port, mode, firmware, configuration = fields = self._ip_fields()
            checks = tuple(check for checked, check in (
                (firmware, FollowUp.FIRMWARE_ADVISORIES), (configuration, FollowUp.CONFIGURATION_REVIEW),
            ) if mode is Mode.INTERACTIVE and checked)
            if mode is Mode.INTERACTIVE and not checks:
                raise ConfigError("Select at least one offline follow-up.")
            plan = propose(ip, mode, port=int(port), allow_public=None, checks=checks)
        except (ConfigError, ValueError) as error:
            status.update(str(error) if isinstance(error, ConfigError) else "Enter a valid TCP port.")
            self.sync_start_button()
            return
        self.reviewed = (fields, plan)
        status.update(describe(plan))
        self.sync_start_button()
        self.query_one("#start").focus()

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id in {"target-ip", "target-port"}:
            self.sync_start_button()

    def on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        if event.checkbox.id in {"firmware", "review"}:
            self.sync_start_button()

    def sync_start_button(self):
        start = self.query_one("#start", Button)
        if self.reviewed and self.reviewed[0] != self._ip_fields():
            self.reviewed = None
            self.query_one("#new-state", Static).update("Scope changed. Review it again before starting.")
        public = self.reviewed and self.reviewed[1].public
        start.label = ("Authorize public scope" if public else "Authorize and start") if self.reviewed else "Start assessment"
        has_ip = self.query_one("#target-ip", Input).value.strip()
        saved = self.query_one("#target", Select).value is not Select.BLANK
        start.disabled = self.running or not (self.reviewed or (saved and not has_ip))
        self.query_one("#decline-scope", Button).disabled = self.running or self.reviewed is None

    def start_assessment(self) -> None:
        if self.running:
            return
        message = self.query_one("#new-state", Static)
        try:
            config = load_config(self.config_path, allow_missing=True)
            selection = self.query_one("#target", Select).value

            mode = Mode(self.query_one("#mode", Select).value)
            checks = tuple(check for check, widget in (
                (FollowUp.FIRMWARE_ADVISORIES, "#firmware"), (FollowUp.CONFIGURATION_REVIEW, "#review"),
            ) if mode is Mode.INTERACTIVE and self.query_one(widget, Checkbox).value)
            if mode is Mode.INTERACTIVE and not checks:
                raise ConfigError("Select at least one offline follow-up.")
            fields = self._ip_fields()
            if fields[0]:
                if self.reviewed is None or self.reviewed[0] != fields:
                    self.query_one("#start", Button).label = "Start assessment"
                    raise ConfigError("Review the current IP scope before authorizing it.")
                request = self.reviewed[1].authorize(True)
                self.reviewed = None
                self.sync_start_button()
            elif selection is not Select.BLANK:
                request = config.request(selection, mode, checks)
            else:
                raise ConfigError("Enter a target IP or select a saved authorized target.")
            identity = self.query_one("#identity-evidence", Input).value.strip()
            if identity:
                request = replace(request, identity_evidence=Path(identity).expanduser().resolve())
            siemens = self.query_one("#siemens-evidence", Input).value.strip()
            catalog = self.query_one("#siemens-advisories", Input).value.strip()
            advisory = self.query_one("#advisory-catalog", Input).value.strip()
            capture = self.query_one("#pcap", Input).value.strip()
            diagnostic = self.query_one("#diagnostic-export", Input).value.strip()
            request = replace(
                request, capture=Path(capture).expanduser().resolve() if capture else None,
                capture_synthetic=self.query_one("#pcap-synthetic", Checkbox).value,
                diagnostic_export=Path(diagnostic).expanduser().resolve() if diagnostic else None,
                siemens_evidence=(Path(siemens).expanduser().resolve(),) if siemens else (),
                siemens_advisories=Path(catalog).expanduser().resolve() if catalog else None,
                advisory_catalog=Path(advisory).expanduser().resolve() if advisory else None,
            )
        except ConfigError as error:
            message.update(str(error))
            return
        self.cancelled.clear()
        self.running = True
        self.last_result = None
        self.session_id = None
        self.current_state = None
        self.current_target = request.target
        self.query_one("#decision-code", Select).set_options([])
        self.query_one("#decision-data", Static).update("")
        self.query_one("#chat-answer", Static).update("Waiting for evidence from the current assessment.")
        self.show_context("running")
        self.action_screen_tab("progress")
        self.sync_start_button()
        self.query_one("#cancel", Button).disabled = False
        self.query_one("#progress-bar", ProgressBar).update(total=len(request.ports), progress=0)
        self.query_one("#progress-state", Static).update(f"{request.target} · {request.profile} · checking scope")
        for view_id in ("services-data", "findings-data", "siemens-data", "recommendations-data"):
            self.query_one(f"#{view_id}", Static).update("Assessment in progress.")
        message.update("")
        self.run_assessment(request, config.reports_dir, config.sessions_path)

    @work(thread=True, exit_on_error=False)
    def run_assessment(self, request, output_dir, sessions_path) -> None:
        try:
            result = execute_session(
                assess_target, request, SessionStore(sessions_path), output_dir=output_dir, cancelled=self.cancelled.is_set,
                emit=lambda event: self.call_from_thread(self.display_event, event),
            )
        except Exception:
            self.call_from_thread(self.display_error)
        else:
            self.call_from_thread(self.display_result, result)

    def show_context(self, status):
        target = self.current_target or "No assessment open"
        self.query_one("#workspace-context", Static).update(f"{target} · {status}")

    def display_event(self, event) -> None:
        self.session_id = event.run_id
        if event.assessment_state is not None:
            self.current_state = event.assessment_state
        self.show_context(event.status)
        if event.completed is not None:
            self.query_one("#progress-bar", ProgressBar).update(progress=event.completed)
        text = event_text(event)
        if self.cancelled.is_set():
            text += " · stop requested"
        self.query_one("#progress-state", Static).update(text)

    def action_cancel_assessment(self) -> None:
        if self.running:
            self.cancelled.set()
            self.query_one("#cancel", Button).disabled = True
            self.query_one("#progress-state", Static).update("Stop requested · current attempt may finish first.")

    def _finished(self) -> None:
        self.running = False
        self.sync_start_button()
        self.query_one("#cancel", Button).disabled = True

    def display_error(self) -> None:
        self._finished()
        self.show_context("failed")
        self.query_one("#progress-state", Static).update("Assessment failed. No result was received.")

    def display_result(self, result) -> None:
        self._finished()
        self.last_result = result
        self.session_id = result.run.run_id
        self.current_state = result.assessment_state
        self.show_context(result.run.status)
        view = result_view(result)
        self.query_one("#progress-state", Static).update(
            f"{view['status']} · {view['origin'] or 'no evidence'}"
            + (f" · {view['reason']}" if view["reason"] else "")
            + (f"\nReport saved · {Path(view['report_path']).name}" if view["report_path"] else "")
        )
        self.render_result(view)
        self.refresh_reports()

    def render_result(self, view):
        view = view or {"observations": [], "device": None, "advisory_candidates": [], "recommendations": []}
        self.query_one("#services-data", Static).update("\n".join(service_lines(view)) or "No observations.")
        findings = ["Confirmed vulnerability findings: 0", *finding_lines(view)]
        if self.current_state is not None:
            findings.append(explain_assessment(self.current_state, Question.IDENTITY))
            for fact in self.current_state["facts"]:
                findings.append(f"{fact['field']} · {fact['confidence']} · {fact.get('source', 'source unknown')}")
            missing = self.current_state["missing_information"]
            if missing:
                findings.append("Unknown: " + ", ".join(missing))
        self.query_one("#findings-data", Static).update("\n".join(findings))
        self.query_one("#siemens-data", Static).update("\n".join(siemens_lines(view) + identification_lines(view)) or
                                                     "No device or firmware evidence. Remote identity remains unavailable.")
        self.query_one("#recommendations-data", Static).update(
            "\n\n".join(recommendation_lines(view)) or "No recommendations."
        )
        self.query_one("#decision-code", Select).set_options([
            (item["code"].replace("_", " ").capitalize(), item["code"]) for item in view["recommendations"]
        ])
        self.display_decisions()
        self.query_one("#chat-answer", Static).update("Select a topic to explain the current session.")
