"""Textual adapter. It consumes requests, events and results from the shared engine."""
from dataclasses import replace
import json
from pathlib import Path
from threading import Event

from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import VerticalScroll
from textual.widgets import (
    Button, Checkbox, Footer, Header, Input, ProgressBar, Select, Static, TabbedContent, TabPane, Tabs,
)

from .adaptive_state import Question
from .brain import explain_assessment
from .copilot import Copilot
from .diagnostics import dependency_status
from .operator_config import ConfigError, RegisteredTarget, load_config, validate_target
from .sessions import SessionStore, execute_session
from .operator_reports import read_report, report_paths
from .presentation import UNAVAILABLE, event_text, finding_lines, recommendation_lines, result_view, service_lines, siemens_lines, identification_lines
from .target_assessment import assess_target
from .target_models import FollowUp, Mode


class OperatorApp(App):
    TITLE = "OT Safe Assessment Agent"
    SUB_TITLE = "Operator workbench"
    BINDINGS = [
        Binding("ctrl+n", "screen_tab('new')", "New", priority=True),
        Binding("ctrl+p", "screen_tab('progress')", "Progress", priority=True),
        Binding("ctrl+r", "screen_tab('reports')", "Reports", priority=True),
        Binding("ctrl+g", "screen_tab('config')", "Configuration", priority=True),
        Binding("ctrl+d", "diagnostics", "Diagnostics", priority=True),
        Binding("ctrl+x", "cancel_assessment", "Cancel run", priority=True),
    ]
    CSS = """
    TabPane { padding: 1 2; }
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

    def compose(self) -> ComposeResult:
        yield Header()
        with TabbedContent(initial="dashboard"):
            with TabPane("Dashboard", id="dashboard"):
                yield Static("Assessment workbench", classes="section")
                yield Static("", id="dashboard-state", markup=False)
                yield Button("New assessment", id="open-new", variant="primary")
                yield Static("Unavailable: " + ", ".join(UNAVAILABLE), markup=False)
            with TabPane("New", id="new"):
                yield Static("New assessment", classes="section")
                with VerticalScroll():
                    yield Select([], prompt="Registered target", id="target")
                    yield Select([(mode.value.title(), mode.value) for mode in Mode], value="quick", id="mode")
                    yield Checkbox("Interactive follow-up · firmware advisories", value=True, id="firmware")
                    yield Checkbox("Interactive follow-up · configuration review", id="review")
                    yield Input(placeholder="Optional imported identity JSON", id="identity-evidence")
                    yield Input(placeholder="Optional Siemens evidence JSON", id="siemens-evidence")
                    yield Input(placeholder="Optional Siemens advisory JSON", id="siemens-advisories")
                    yield Input(placeholder="Optional local PCAP", id="pcap")
                    yield Checkbox("Label PCAP as synthetic", id="pcap-synthetic")
                    yield Input(placeholder="Optional OPC UA DI diagnostic manifest", id="diagnostic-export")
                yield Button("Start assessment", id="start", variant="primary")
                yield Static("", id="new-state", markup=False)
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
            with TabPane("Reports", id="reports"):
                yield Select([], prompt="Select a previous report", id="report-select")
                yield Button("Refresh reports", id="refresh")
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
                yield Static("Run an assessment to enable local explanations.", id="chat-answer", markup=False)
            with TabPane("Doctor", id="doctor"):
                with VerticalScroll():
                    yield Static("Dependency diagnostics", classes="section")
                    yield Static("Open this tab to inspect dependencies.", id="doctor-data", markup=False)
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#config-path", Static).update(str(self.config_path))
        self.refresh_targets()
        self.refresh_reports()

    def action_screen_tab(self, tab: str) -> None:
        tabs = self.query_one(TabbedContent)
        tabs.query_one(Tabs).focus()
        tabs.active = tab

    def action_diagnostics(self) -> None:
        self.action_screen_tab("doctor")

    def on_tabbed_content_tab_activated(self, event: TabbedContent.TabActivated) -> None:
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
            self.query_one("#mode", Select).value = config.preferences.mode
            message = f"{len(config.targets)} registered target(s)."
            if not config.targets:
                message += " Add an offline fixture or explicitly authorize a TCP endpoint in Config."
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
        if event.select.id != "report-select" or event.value is Select.BLANK:
            return
        try:
            report = read_report(Path(event.value))
            preview = json.dumps(report, indent=2)[:20_000]
        except (OSError, ValueError, RecursionError):
            preview = "Unable to read this report."
        self.query_one("#report-data", Static).update(preview)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        choice = event.button.id
        if choice == "open-new":
            self.action_screen_tab("new")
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

    def ask_copilot(self) -> None:
        widget = self.query_one("#chat-answer", Static)
        if self.last_result is None or self.last_result.assessment_state is None:
            widget.update("Run an assessment first.")
            return
        try:
            identifier = self.last_result.run.run_id
            store = SessionStore(load_config(self.config_path).sessions_path)
            previous = tuple(Question(row["topic"]) for row in store.conversation(identifier))
            answer = Copilot().ask(self.last_result.assessment_state,
                                   Question(self.query_one("#chat-topic", Select).value), previous)
            store.remember(identifier, answer)
            widget.update(answer.explanation)
        except (ValueError, OSError):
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

    def start_assessment(self) -> None:
        if self.running:
            return
        message = self.query_one("#new-state", Static)
        try:
            config = load_config(self.config_path)
            selection = self.query_one("#target", Select).value
            if selection is Select.BLANK:
                raise ConfigError("Select a registered target.")
            mode = Mode(self.query_one("#mode", Select).value)
            checks = tuple(check for check, widget in (
                (FollowUp.FIRMWARE_ADVISORIES, "#firmware"), (FollowUp.CONFIGURATION_REVIEW, "#review"),
            ) if mode is Mode.INTERACTIVE and self.query_one(widget, Checkbox).value)
            if mode is Mode.INTERACTIVE and not checks:
                raise ConfigError("Select at least one offline follow-up.")
            request = config.request(selection, mode, checks)
            identity = self.query_one("#identity-evidence", Input).value.strip()
            if identity:
                request = replace(request, identity_evidence=Path(identity).expanduser().resolve())
            siemens = self.query_one("#siemens-evidence", Input).value.strip()
            catalog = self.query_one("#siemens-advisories", Input).value.strip()
            capture = self.query_one("#pcap", Input).value.strip()
            diagnostic = self.query_one("#diagnostic-export", Input).value.strip()
            request = replace(
                request, capture=Path(capture).expanduser().resolve() if capture else None,
                capture_synthetic=self.query_one("#pcap-synthetic", Checkbox).value,
                diagnostic_export=Path(diagnostic).expanduser().resolve() if diagnostic else None,
                siemens_evidence=(Path(siemens).expanduser().resolve(),) if siemens else (),
                siemens_advisories=Path(catalog).expanduser().resolve() if catalog else None,
            )
        except ConfigError as error:
            message.update(str(error))
            return
        self.cancelled.clear()
        self.running = True
        self.last_result = None
        self.action_screen_tab("progress")
        self.query_one("#start", Button).disabled = True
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

    def display_event(self, event) -> None:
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
        self.query_one("#start", Button).disabled = False
        self.query_one("#cancel", Button).disabled = True

    def display_error(self) -> None:
        self._finished()
        self.query_one("#progress-state", Static).update("Assessment failed. No result was received.")

    def display_result(self, result) -> None:
        self._finished()
        self.last_result = result
        view = result_view(result)
        run = result.run
        self.query_one("#progress-state", Static).update(
            f"{run.status} · {result.origin or 'no evidence'}"
            + (f" · {run.reason}" if run.reason else "")
            + (f"\nReport: {run.report_path}" if run.report_path else "")
        )
        self.query_one("#services-data", Static).update("\n".join(service_lines(view)) or "No observations.")
        findings = ["Confirmed vulnerability findings: 0", *finding_lines(view)]
        if result.assessment_state is not None:
            findings.append(explain_assessment(result.assessment_state, Question.IDENTITY))
            missing = result.assessment_state["missing_information"]
            if missing:
                findings.append("Unknown: " + ", ".join(missing))
        self.query_one("#findings-data", Static).update("\n".join(findings))
        self.query_one("#siemens-data", Static).update("\n".join(siemens_lines(view) + identification_lines(view)) or "No Siemens evidence.")
        self.query_one("#recommendations-data", Static).update(
            "\n\n".join(recommendation_lines(view)) or "No recommendations."
        )
        self.refresh_reports()
