"""Textual adapter. It consumes requests, events and results from the shared engine."""
from collections import deque
from dataclasses import replace
from datetime import UTC, datetime
from ipaddress import ip_address
import json
from pathlib import Path
import sqlite3
import subprocess
import tarfile
from tempfile import NamedTemporaryFile, TemporaryDirectory
from threading import Event
from time import monotonic

from rich.text import Text

from textual import on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import (
    Button, Checkbox, Collapsible, ContentSwitcher, DataTable, Input, Label, OptionList, ProgressBar, Select, SelectionList, Static, TabbedContent, TabPane, TextArea,
)
from textual.widgets.option_list import Option

from .assessment_plan import describe, local_file_available, propose
from .adaptive_state import Question
from .copilot import Copilot
from .diagnostics import dependency_status, describe_dependencies
from . import dependencies
from .assessment_review import MODE_DESCRIPTIONS, MODE_LABELS
from .operator_config import ConfigError, RegisteredTarget, load_config, validate_target
from .sessions import SessionStore, execute_session, preview_saved_evidence, session_state
from .operator_reports import read_report, report_paths
from .presentation import result_view
from .operator_result import activity_section, result_metrics, service_rows
from .research_connectors import ResearchEngine, ResearchSource
from .updates import (
    Installation, UpdateError, check_release, compatibility, default_channel, install_release, installed_version, rollback,
)
from .target_assessment import assess_target
from .target_models import ASSESSMENT_METHODS, FollowUp, Mode
from .industrial import capability_matrix
from .industrial_lab import list_adapters, run_lab, compare_recordings, save_record
from .external_lab import ADAPTERS as EXTERNAL_ADAPTERS
from .report_exports import export_report
from .report_view import Section, advisory_sections, evidence_sections, label, report_sections
from .tui_components import EvidenceFilePicker, ExportScreen, HelpScreen, Navigation, OfflineReview, ReportScroll, render_sections, section_body


from .tui_assessment import ActivityTable, MetricGrid, ServiceTable, recommendation_cards


NAVIGATION = (
    ("Assessment", "assessment"), ("Results", "results"), ("Copilot", "copilot"),
    ("History", "archive"), ("Tools", "tools"), ("Settings", "settings"), ("Exit", "exit"),
)
SUBSECTIONS = {
    "assessment": (("Assessment", "new"),),
    "results": (("Overview", "progress"), ("Services", "services"), ("Device", "siemens"),
                ("Findings", "findings"), ("Next steps", "recommendations"), ("Details", "reports")),
    "copilot": (("Copilot", "copilot"),),
    "archive": (("History", "history"), ("Resume", "resume"), ("Assets", "assets"), ("Activity", "dashboard")),
    "tools": (("Dependencies", "dependencies"), ("Doctor", "doctor"), ("Protocols", "protocols"),
              ("Lab", "lab"), ("Advisories", "research")),
    "settings": (("Configuration", "config"), ("Updates", "updates")),
}
PAGE_GROUP = {page: group for group, links in SUBSECTIONS.items() for _, page in links}
PAGE_GROUP.update(scope="assessment", execution="assessment")
CHAT = {
    Question.IDENTITY: "What do we know about this device?",
    Question.PROTOCOL: "What do the port observations tell us?",
    Question.ADVISORIES: "Which advisories should I review?",
    Question.NEXT_STEPS: "What should I verify next?",
}
HELP = {
    "dashboard": "Use the navigation list to open a workspace. Start with New assessment.",
    "new": "Enter a literal target IP. Review the exact scope. Authorize the run or decline.",
    "execution": "Ctrl+X requests cancellation. Completed operations remain in the report.",
    "progress": "Select an endpoint or open Technical details to inspect the supporting evidence.",
    "reports": "Select a saved report or open the current run. Use the report tabs for evidence, raw JSON and exports.",
    "copilot": "Ask a suggested question or enter a supported topic such as identity, protocol, advisories or next steps.",
}

LOCAL_ERRORS = (ValueError, OSError, sqlite3.Error)


class OperatorApp(App):
    TITLE = "OT Safe Assessment Agent"
    SUB_TITLE = "Operator workbench"
    BINDINGS = [
        Binding("escape", "back", priority=True, show=False),
        Binding("f1", "help_view", priority=True, show=False),
        Binding("f2", "focus_navigation", priority=True, show=False),
        Binding("ctrl+n", "screen_tab('new')", priority=True, show=False),
        Binding("ctrl+p", "screen_tab('progress')", priority=True, show=False),
        Binding("ctrl+r", "screen_tab('reports')", priority=True, show=False),
        Binding("ctrl+g", "screen_tab('config')", priority=True, show=False),
        Binding("f6", "screen_tab('doctor')", priority=True, show=False),
        Binding("ctrl+x", "cancel_assessment", priority=True, show=False),
        Binding("ctrl+q", "safe_exit", priority=True, show=False),
    ]
    CSS = """
    #inventory-sources { height: 6; }
    #selected-evidence { height: 3; margin-bottom: 0; }
    #target-ip { width: 1fr; }
    #target-port { width: 32; max-width: 100%; }
    #new-fields Select { margin-bottom: 0; }
    #new-fields Checkbox { margin-bottom: 0; }
    #new-state { color: #EAB308; height: auto; }
    Screen { background: #0D141C; color: #E2E8F0; }
    #app-header { background: #17242F; color: #5EEAD4; height: 1; padding: 0 1; text-style: bold; }
    #workspace-context { height: 1; color: #94A3B8; padding: 0 1; background: #17242F; }
    #workbench { height: 1fr; }
    #navigation { width: 14; height: 1fr; background: #17242F; color: #E2E8F0;
                  border: none; padding: 0 1; scrollbar-size: 1 1; }
    #navigation > .option-list--option-highlighted { color: #5EEAD4; background: #30444E; text-style: bold; }
    #navigation:focus > .option-list--option-highlighted { color: #0D141C; background: #5EEAD4; text-style: bold; }
    #workspace-view { display: none; }
    .narrow #navigation { display: none; }
    .narrow #workspace-view { display: block; margin: 0 1; }
    #workspace { width: 1fr; height: 1fr; }
    #subnav { height: auto; margin: 0 1 1 1; }
    #subnav Horizontal { height: auto; }
    #subnav Button { margin-right: 0; padding: 0; }
    #subnav Button.current { background: #5EEAD4; color: #0D141C; text-style: bold; }
    #pages { width: 1fr; height: 1fr; }
    #scope-overview { color: #5EEAD4; }
    #pages > TabPane { padding: 0 1; }
    #keys { height: 1; padding: 0 1; color: #94A3B8; background: #17242F; }
    VerticalScroll { height: 1fr; scrollbar-size: 1 1; }
    VerticalScroll:focus { border-left: tall #5EEAD4; }
    .actions { height: auto; margin: 0 0 1 0; }
    .actions Button { margin-right: 1; }
    #scope-actions { layout: horizontal; height: auto; }
    #start { min-width: 22; }
    .small #scope-actions { layout: vertical; }
    .small #scope-actions Button { width: 100%; margin-right: 0; }
    #new-state, #chat-answer, #update-data, #asset-overview { height: auto; }
    Collapsible { padding: 0; }
    Collapsible Contents { padding: 0 1; }
    Input, Select, Checkbox, ProgressBar { margin: 0 0 1 0; }
    Button { min-width: 0; width: auto; height: 1; padding: 0 1; border: none;
             background: #17242F; color: #E2E8F0; }
    Button.-primary { background: #5EEAD4; color: #0D141C; }
    Button:focus { text-style: bold reverse; }
    Button:disabled { color: #a6b0ba; opacity: 60%; }
    .section { text-style: bold; color: #5EEAD4; margin: 0 0 1 0; }
    .status { color: #94A3B8; }
    #report-tabs { height: 1fr; }
    #report-tabs ContentTabs { height: 2; }
    #report-tabs TabPane { padding: 0; }
    #report-tabs VerticalScroll { height: 1fr; }
    #report-export-actions { height: auto; }
    #report-export-actions Button { margin: 0 0 1 0; }
    #dependency-pick { height: 7; }
    #dependency-controls { height: auto; }
    #dependency-controls Button { margin-bottom: 1; }
    .dashboard-metrics { color: #E2E8F0; }
    #assessment-primary, #scope-panel { height: auto; max-width: 87; background: #17242F;
                                        border-left: tall #5EEAD4; padding: 1 1; }
    #assessment-primary Input, #assessment-primary Select { margin: 0; }
    #assessment-primary Input, #assessment-primary Select > SelectCurrent { border: tall #30444E; }
    #assessment-primary Input:focus, #assessment-primary Select:focus > SelectCurrent { border: tall #5EEAD4; }
    #method-description { color: #94A3B8; height: auto; width: 100%; margin-bottom: 1; }
    #assessment-options { margin-top: 1; }
    #scope-requirements { height: auto; width: 100%; color: #94A3B8; margin-top: 1; }
    #scope-overview.unavailable, #result-note { color: #EAB308; height: auto; }
    #scope-scroll, #new-fields { height: 1fr; }
    #execution-status, #execution-current, #execution-counts { height: auto; width: 100%; }
    #execution-current { color: #5EEAD4; }
    #execution-progress { margin: 0; }
    #execution-log, #services-table, #dependency-inventory { height: 1fr; }
    #services-data, #result-note { height: auto; width: 100%; }
    #services-data { color: #94A3B8; }
    #result-actions { height: auto; }
    #result-actions Horizontal { height: 1; margin-bottom: 1; }
    #result-actions Button { margin-right: 1; }
    #progress-state { height: auto; color: #5EEAD4; text-style: bold; }
    #result-activity { color: #94A3B8; height: auto; }
    #quick-services { height: 5; min-height: 3; }
    MetricGrid { height: 8; grid-size: 3 3; grid-rows: 2; grid-gutter: 1 1; }
    .metric { height: 2; padding: 0 0 0 1; background: #17242F; border-left: tall #30444E; }
    .metric-label { color: #94A3B8; width: 100%; }
    .metric-value { color: #5EEAD4; text-style: bold; width: 100%; }
    .metric-value.muted { color: #94A3B8; }
    .recommendation { height: auto; background: #17242F; border-left: tall #30444E; padding: 0 1; margin-bottom: 1; }
    .recommendation Label { width: 100%; }
    .recommendation-title { color: #5EEAD4; text-style: bold; }
    #recommendations-data { height: auto; }
    #manual-decision Select { margin-bottom: 0; }
    DataTable { background: #0D141C; color: #E2E8F0; }
    DataTable > .datatable--header, DataTable > .datatable--even-row { background: #17242F; }
    DataTable > .datatable--header { color: #5EEAD4; text-style: bold; }
    DataTable > .datatable--cursor { background: #30444E; color: #E2E8F0; }
    #dependency-pick { height: 7; }
    #dependency-inventory { min-height: 5; }
    #dependency-manage-scroll, #dependency-log-scroll { height: 8; }
    #dependency-log { color: #94A3B8; }
    #dependencies > Collapsible { margin-top: 1; }

    """

    def __init__(self, path: Path, *, start_in_assessment=False):
        super().__init__()
        self.workbench = None
        self.config_path = path
        self.start_in_assessment = start_in_assessment
        self.cancelled = Event()
        self.running = False
        self.last_result = None
        self.reviewed = None
        self.evidence_parent = None
        self.evidence_directory = Path.cwd()
        self.session_id = None
        self.current_state = None
        self.current_target = ""
        self.available_release = None
        self.update_busy = False
        self.dependencies_busy = False
        self.dependency_lines = deque(maxlen=14)
        self.focus_request = 0
        self.lab_busy = False
        self.lab_record = None
        self.restart_entry = None
        self.version = installed_version()
        self.page_history = []
        self.report_data = None
        self.report_path = None
        self.report_target = None
        self.context = "No assessment open"
        self.operations = {}
        self.execution_started = None
        self.active_report_status = None

    def compose(self) -> ComposeResult:
        yield Static("OT SAFE  /  WORKBENCH     " + self.version, id="app-header", markup=False)
        yield Static(self.context, id="workspace-context", markup=False)
        yield Select(NAVIGATION, prompt="Navigate to a section", id="workspace-view")
        with Horizontal(id="workbench"):
            yield Navigation(*(Option(title, id=page) for title, page in NAVIGATION), id="navigation", wrap=False)
            with Vertical(id="workspace"):
                with ContentSwitcher(initial="sub-assessment", id="subnav"):
                    for group, links in SUBSECTIONS.items():
                        with Horizontal(id=f"sub-{group}"):
                            if len(links) > 1:
                                for title, page in links:
                                    button = Button(title, id=f"go-{page}")
                                    button.styles.width = len(title) + 2
                                    yield button
                yield from self.compose_pages()
        yield Static("", id="keys", markup=False)

    def compose_pages(self) -> ComposeResult:
        with ContentSwitcher(initial="new", id="pages"):
            with TabPane("Dashboard", id="dashboard"):
                with VerticalScroll(id="dashboard-scroll"):
                    yield Static("Assessment dashboard", classes="section")
                    yield Button("Operational assessment   Ctrl+N", id="menu-new", variant="primary")
                    yield Static("", id="dashboard-state", classes="dashboard-metrics", markup=False)
                    yield Static("Recent assessments", classes="section")
                    yield Static("No saved assessments.", id="dashboard-recent", markup=False)
                    yield Static("Operating limits", classes="section")
                    yield Static(
                        "Live scope permits TCP connection attempts only. Remote industrial identity is unavailable.",
                        classes="status", markup=False,
                    )
            with TabPane("Operational Assessment", id="new"):
                yield Static("Assessment", classes="section")
                with VerticalScroll(id="new-fields"):
                    with Vertical(id="assessment-primary"):
                        yield Label("Target IP")
                        yield Input(placeholder="IPv4 or IPv6 address", id="target-ip")
                        yield Label("Assessment method")
                        yield Select([(MODE_LABELS[mode], mode.value) for mode in ASSESSMENT_METHODS],
                                     value="full", id="mode", allow_blank=False)
                        yield Label(MODE_DESCRIPTIONS[Mode.FULL], id="method-description", markup=False)
                        yield Button("Review & Start", id="review-scope", variant="primary")
                        yield Button("Start saved target", id="start-saved", disabled=True)
                        yield Static("", id="new-state", markup=False)
                    with Collapsible(title="Advanced options", id="assessment-options"):
                        yield Input(placeholder="Optional exact TCP port", id="target-port")
                        yield Checkbox("Allow one official advisory lookup for recognized product evidence", id="public-advisories")
                        yield Button("Add evidence file", id="choose-evidence")
                        yield Label("Selected evidence files (one path per line)")
                        yield TextArea(id="selected-evidence", soft_wrap=False)
                        yield Static("", id="attachment-context", markup=False)
                        yield Checkbox("Analyze local evidence offline", id="industrial-offline")
                        yield Input(placeholder="Independent engineering CSV or diagnostic JSON", id="validation-reference")
                        yield Button("Choose engineering reference", id="choose-reference")
                        yield Input(placeholder="Operational evidence manifest (optional)", id="evidence-bundle")
                        yield Checkbox("Label selected evidence as simulated", id="selected-simulated")
                        yield Select([], prompt="Or select a saved authorized target", id="target")
                        yield Checkbox("Interactive follow-up · firmware advisories", value=True, id="firmware")
                        yield Checkbox("Interactive follow-up · configuration review", id="review")
                        yield Input(placeholder="Optional imported identity JSON", id="identity-evidence")
                        yield Input(placeholder="Optional Siemens evidence JSON", id="siemens-evidence")
                        yield Input(placeholder="Optional Siemens advisory JSON", id="siemens-advisories")
                        yield Input(placeholder="Optional general advisory catalog", id="advisory-catalog")
                        yield Input(placeholder="Optional local PCAP", id="pcap")
                        yield Checkbox("Label PCAP as synthetic", id="pcap-synthetic")
                        yield Input(placeholder="Optional OPC UA DI diagnostic manifest", id="diagnostic-export")
                        yield Input(placeholder="Optional generic industrial evidence", id="industrial-evidence")
                        yield Label("Inventory sources · one FORMAT=PATH per line (nmap, tshark, zeek, suricata)")
                        yield TextArea(id="inventory-sources", soft_wrap=False)
                        yield Input(placeholder="Optional vendor-neutral advisory catalog", id="industrial-catalog")
            with TabPane("Scope review", id="scope"):
                yield Label("Scope review", classes="section")
                with VerticalScroll(id="scope-scroll"):
                    with Vertical(id="scope-panel"):
                        yield Label("", id="scope-overview", markup=False)
                        yield Label("", id="scope-requirements", markup=False)
                with Vertical(id="scope-actions", classes="actions"):
                    yield Button("Edit / decline", id="decline-scope")
                    yield Button("Authorize and start", id="start", disabled=True, variant="primary")
            with TabPane("Resume Assessment", id="resume"):
                yield Static("Resume Assessment", classes="section")
                yield Static("Open a saved assessment in the workspace. Review saved scope again in Operational Assessment before any new target activity.", classes="status")
                yield Select([], prompt="Select a saved session", id="resume-select")
                yield Button("Open saved workspace", id="resume-session", variant="primary")
                yield Static("", id="resume-state", markup=False)
            with TabPane("Assessment History", id="history"):
                with VerticalScroll():
                    yield Static("Assessment History", classes="section")
                    yield Input(placeholder="Filter by asset name, then press Enter", id="history-filter")
                    yield Static("No saved assessments.", id="history-data", markup=False)
            with TabPane("Asset Intelligence", id="assets"):
                with VerticalScroll():
                    yield Static("Asset Intelligence", classes="section")
                    yield Static("Automatically recorded assets and saved scopes.", classes="status")
                    yield Static("No assessment assets yet.", id="asset-overview", markup=False)
                    yield Button("Open device evidence", id="open-device")
            with TabPane("Execution", id="execution"):
                yield Label("Assessment in progress", classes="section")
                yield Label("", id="execution-status", markup=False)
                yield Label("PENDING · Scope validation", id="execution-current", markup=False)
                yield Label("", id="execution-counts", markup=False)
                yield ProgressBar(total=None, show_percentage=False, show_eta=False, id="execution-progress")
                yield ActivityTable(id="execution-log")
                with Horizontal(classes="actions"):
                    yield Button("Cancel assessment", id="cancel", disabled=True)
                    yield Button("Live evidence", id="execution-evidence")
            with TabPane("Results", id="progress"):
                yield Label("No assessment open", id="progress-state", markup=False)
                with VerticalScroll(id="progress-scroll"):
                    yield MetricGrid()
                    yield Label("", id="result-note", markup=False)
                    yield Label("", id="result-activity", markup=False)
                    yield ServiceTable(id="quick-services", compact=True)
                with Vertical(id="result-actions"):
                    with Horizontal():
                        yield Button("Next steps", id="result-next", variant="primary")
                        yield Button("Ask Copilot", id="progress-copilot")
                        yield Button("Technical details", id="progress-report")
                    with Horizontal():
                        yield Button("Services", id="result-services")
                        yield Button("Export report", id="result-export")
                        yield Button("New assessment", id="result-new")
            with TabPane("Services", id="services"):
                yield Label("Service inventory", classes="section")
                yield ServiceTable(id="services-table")
                yield Label("No scoped endpoint observations.", id="services-data", markup=False)
            with TabPane("Findings", id="findings"):
                with VerticalScroll():
                    yield Static("Findings and evidence", classes="section")
                    yield Static("No evidence yet.", id="findings-data", markup=False)
            with TabPane("Siemens", id="siemens"):
                with VerticalScroll():
                    yield Static("Device and encryption intelligence", classes="section")
                    yield Static("No device evidence yet.", id="siemens-data", markup=False)
            with TabPane("Follow-ups", id="recommendations"):
                with VerticalScroll():
                    yield Static("Defensive recommendations", classes="section")
                    yield Vertical(id="recommendations-data")
                yield Button("Attach approved evidence", id="attach-evidence")
                with Collapsible(title="Record a manual review decision", id="manual-decision"):
                    yield Select([], prompt="Select a recommendation", id="decision-code")
                    with Horizontal(classes="actions"):
                        yield Button("Approve manual review", id="approve-check")
                        yield Button("Reject", id="reject-check")
                    yield Static("", id="decision-data", markup=False)
            with TabPane("Reports", id="reports"):
                yield Static("Technical details", classes="section")
                yield Select([], prompt="Choose a saved report (UTC)", id="report-select")
                with Horizontal(classes="actions"):
                    yield Button("Current report", id="current-report")
                    yield Button("Live evidence", id="partial-report")
                    yield Button("Refresh", id="refresh")
                with TabbedContent(initial="report-summary", id="report-tabs"):
                    with TabPane("Summary", id="report-summary"):
                        with ReportScroll(id="report-scroll"):
                            yield Static("", id="report-timeline", markup=False)
                            yield Static("Choose a report or open the current assessment.", id="report-data", markup=False)
                    with TabPane("Evidence", id="report-evidence"):
                        with ReportScroll(id="evidence-scroll"):
                            yield Static("Select a report to inspect its evidence.", id="report-evidence-state", markup=False)
                            yield Vertical(id="evidence-items")
                    with TabPane("Advanced", id="report-advanced"):
                        with ReportScroll(id="advanced-scroll"):
                            with Vertical(id="report-export-actions"):
                                yield Button("View raw JSON", id="raw-report")
                                yield Button("Export JSON", id="export-json")
                                yield Button("Export HTML report", id="export-html")
                                yield Button("Export CSV evidence", id="export-csv")
                                yield Button("Locate saved report", id="locate-report")
                            yield Static("", id="report-advanced-data", markup=False)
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
                yield Static("Assessment copilot", classes="section")
                yield Static("Deterministic · Local evidence · No provider or API key", classes="status", markup=False)
                with VerticalScroll(id="chat-scroll"):
                    yield Static("Run or resume an assessment for local explanations.", id="chat-answer", markup=False)
                yield Select([(title, topic.value) for topic, title in CHAT.items()],
                             value=Question.IDENTITY.value, id="chat-topic")
                yield Input(placeholder="Ask about identity, protocol, advisories or next steps", id="chat-input")
                yield Button("Ask", id="ask", variant="primary")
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
                yield Select([("Stable", "stable"), ("Prerelease", "prerelease")],
                             value=default_channel(self.version), id="update-channel", allow_blank=False)
                yield Static("Review the release notes before installing. Updates use the official public GitHub repository.",
                             classes="status")
                yield ProgressBar(total=100, show_eta=False, id="update-progress")
                with Horizontal(classes="actions"):
                    yield Button("Check GitHub", id="check-updates")
                    yield Button("Approve install", id="prepare-update", disabled=True)
                with Horizontal(classes="actions"):
                    yield Button("Confirm rollback", id="rollback-update", disabled=not Installation.current().has_previous())
                    yield Button("Restart", id="restart-update", disabled=True)
                with VerticalScroll():
                    yield Static("No update check requested.", id="update-data", markup=False)
            with TabPane("Industrial Test Lab", id="lab"):
                yield Static("Industrial Test Lab", classes="section")
                yield Static("Local simulators bind to loopback and shut down after validation.", classes="status")
                options = [((item["backend"] if name in EXTERNAL_ADAPTERS else f"{name.upper()} · {item['backend']}") + ("" if item["available"] else " (unavailable)"), name)
                           for name, item in list_adapters().items()]
                yield Select(options, value="http", id="lab-adapter", allow_blank=False)
                with Horizontal(classes="actions"):
                    yield Button("Start and validate", id="lab-run")
                    yield Button("Save evidence", id="lab-save", disabled=True)
                with Horizontal(classes="actions"):
                    yield Button("Review as assessment", id="lab-assess", disabled=True)
                with Collapsible(title="Optional advisory correlation"):
                    yield Input(placeholder="Path to a local industrial advisory catalog", id="lab-catalog")
                with Collapsible(title="Compare recorded remote lab evidence"):
                    yield Input(placeholder="Private lab ground-truth manifest", id="lab-manifest")
                    yield Input(placeholder="Local synthetic evidence file", id="lab-evidence")
                    yield Button("Compare records offline", id="lab-compare")
                with VerticalScroll():
                    yield Static("Choose a local adapter or compare existing records.", id="lab-data", markup=False)
            with TabPane("Protocol capabilities", id="protocols"):
                with VerticalScroll():
                    yield Static("Protocol capabilities", classes="section")
                    yield Static(
                        "Catalog entries describe planned coverage. An IP or port number never establishes a protocol.",
                        classes="status",
                    )
                    yield Static(render_sections(tuple(
                        Section(item["protocol"].replace("_", " ").upper(),
                                (f"{item['transport']} · {item['constraint']}",
                                 f"Validation: {str(item['validation']).replace('_', ' ')} · {item['simulator'] or 'No simulator'}",
                                 f"Offline: {item['offline']} · Diagnostics: {item['diagnostics']}",
                                 f"Protection: {item['encryption']} · Live: {item['live_target']}"))
                        for item in capability_matrix()
                    )), markup=False)
            with TabPane("Doctor", id="doctor"):
                with VerticalScroll():
                    yield Static("Dependency diagnostics", classes="section")
                    yield Static("Open this tab to inspect dependencies.", id="doctor-data", markup=False)
                    yield Button("Manage dependencies", id="open-dependencies")
            with TabPane("Dependencies", id="dependencies"):
                yield Label("Dependency manager", classes="section")
                yield DataTable(cursor_type="row", zebra_stripes=True, id="dependency-inventory")
                with Horizontal(classes="actions"):
                    yield Button("Check dependencies", id="dependency-check", variant="primary")
                    yield Button("Review updates", id="dependency-updates")
                with Collapsible(title="Manage installation and repair", id="dependency-options"):
                    with VerticalScroll(id="dependency-manage-scroll"):
                        yield SelectionList(*((name, name) for name in dependencies.PACKAGES), id="dependency-pick")
                        yield Checkbox("Allow Debian system changes (administrator approval)", id="dependency-system")
                        with Vertical(id="dependency-controls"):
                            yield Button("Install recommended", id="dependency-recommended")
                            yield Button("Install all supported", id="dependency-all")
                            yield Button("Install selected", id="dependency-selected")
                            yield Button("Repair missing or selected", id="dependency-repair")
                yield Static("", id="dependency-status", markup=False)
                with Collapsible(title="Installation log", id="dependency-log-options"):
                    with VerticalScroll(id="dependency-log-scroll"):
                        yield Static("", id="dependency-log", markup=False)

    def on_mount(self) -> None:
        self.workbench = self.screen
        self.workbench.query_one("#dependency-inventory", DataTable).add_columns("Package", "Manager", "Installed", "Approved")
        self.set_interval(0.2, self.update_execution_clock)
        self.workbench.query_one("#recommendations-data", Vertical).mount(*recommendation_cards({}))
        self.workbench.query_one("#config-path", Static).update(str(self.config_path))
        available = dependency_status()["features"]["target_fixture_assessment"]["status"] == "available"
        self.readiness = "Ready" if available else "Review system diagnostics"
        self.refresh_targets()
        self.refresh_dashboard()
        self.refresh_reports()
        self.apply_layout()
        self.workbench.query_one("#subnav", ContentSwitcher).display = False
        self.sync_start_button()
        nav = self.workbench.query_one("#navigation", Navigation)
        nav.highlighted = 0
        if self.start_in_assessment:
            self.action_screen_tab("new", remember=False)
        else:
            self.action_focus_navigation()
        self.update_footer()

    def on_resize(self, event):
        self.apply_layout()

    def apply_layout(self):
        if self.workbench is None:
            return
        width = self.size.width
        self.workbench.set_class(width < 76, "narrow")
        self.workbench.set_class(width < 62, "small")
        if width < 76 and isinstance(self.focused, Navigation):
            self.workbench.query_one("#workspace-view", Select).focus()
        self.update_footer()

    def update_footer(self):
        footer = self.workbench.query("#keys")
        if not footer:
            return
        tab = self.workbench.query_one("#pages", ContentSwitcher).current
        navigation = "Esc Menu"
        context = {"new": "Enter Review", "execution": "^X Cancel", "reports": "←/→ Tabs",
                   "copilot": "Enter Ask"}.get(tab, "↑/↓ Move")
        keys = [navigation, "↑/↓ Menu", "Enter Open", "Tab Focus", "^R Report", "F1 Help", "^Q Quit", context]
        while len("   ".join(keys)) > self.size.width - 2 and len(keys) > 1:
            keys.pop()
        footer.first(Static).update("   ".join(keys))

    def action_focus_navigation(self):
        self.focus_request += 1
        selector = "#workspace-view" if self.workbench.has_class("narrow") else "#navigation"
        self.workbench.query_one(selector).focus()

    def focus_selected_page(self):
        self.focus_request += 1
        page = self.workbench.query_one("#pages", ContentSwitcher).current
        self.call_after_refresh(self.focus_page, page, self.focus_request)

    def action_focus_workspace(self):
        tab = self.workbench.query_one("#pages", ContentSwitcher).current
        widget = self.workbench.query_one("#" + tab)
        candidates = widget.query("Input, Select, Button, VerticalScroll")
        for candidate in candidates:
            if candidate.focusable:
                candidate.focus()
                return

    def action_screen_tab(self, tab: str, *, remember=True, focus=True) -> None:
        tabs = self.workbench.query_one("#pages", ContentSwitcher)
        if tab != tabs.current and remember and tabs.current:
            self.page_history.append(tabs.current)
            self.page_history = self.page_history[-40:]
        if focus:
            self.screen.set_focus(None)
        tabs.current = tab
        context = {"new": "Assessment · Set target", "scope": "Assessment · Review authorization"}.get(tab, self.context)
        self.workbench.query_one("#workspace-context", Static).update(context)
        self.refresh_page(tab)
        group = PAGE_GROUP[tab]
        subnav = self.workbench.query_one("#subnav", ContentSwitcher)
        subnav.current = f"sub-{group}"
        subnav.display = len(SUBSECTIONS[group]) > 1
        for button in subnav.query(Button):
            button.set_class(button.id == f"go-{tab}", "current")
        navigation = self.workbench.query_one("#navigation", Navigation)
        navigation.highlighted = navigation.get_option_index(group)
        self.focus_request += 1
        if focus:
            self.call_after_refresh(self.focus_page, tab, self.focus_request)
        self.update_footer()

    def focus_page(self, tab, request):
        if (self.screen is not self.workbench or self.focus_request != request
                or self.workbench.query_one("#pages", ContentSwitcher).current != tab):
            return
        if tab == "reports":
            active = self.workbench.query_one("#report-tabs", TabbedContent).active
            selector = {
                "report-summary": "#report-scroll",
                "report-evidence": "#evidence-scroll",
                "report-advanced": "#advanced-scroll",
            }[active]
            self.workbench.query_one(selector).focus()
            return
        focus = {
            "new": "#target-ip", "dashboard": "#dashboard-scroll", "resume": "#resume-select",
            "copilot": "#chat-input", "progress": "#result-next", "dependencies": "#dependency-inventory",
            "execution": "#cancel", "scope": "#decline-scope", "services": "#services-table",
            "research": "#research-id", "updates": "#check-updates", "config": "#asset-name",
        }.get(tab)
        if focus:
            self.workbench.query_one(focus).focus()
        else:
            self.action_focus_workspace()

    def check_action(self, action, parameters):
        if self.workbench is not None and self.screen is not self.workbench and action not in {"focus_next", "focus_previous"}:
            return False
        if action == "back" and self.focused is not None:
            selection = self.focused if isinstance(self.focused, Select) else self.focused.parent
            if isinstance(selection, Select) and selection.expanded:
                return False
        return super().check_action(action, parameters)

    def action_back(self):
        tabs = self.workbench.query_one("#pages", ContentSwitcher)
        if tabs.current == "scope":
            self.decline_scope()
            return
        if not isinstance(self.focused, Navigation) and getattr(self.focused, "id", None) != "workspace-view":
            self.action_focus_navigation()
        elif self.page_history:
            self.action_screen_tab(self.page_history.pop(), remember=False, focus=False)

    def action_help_view(self):
        tab = self.workbench.query_one("#pages", ContentSwitcher).current
        self.push_screen(HelpScreen(HELP.get(tab, "Use the navigation list to move between workbench sections.")))

    def action_safe_exit(self):
        if self.lab_busy:
            self.notify("Wait for the isolated simulator to stop.", severity="warning")
        elif self.update_busy or self.dependencies_busy:
            self.notify("Wait for the package operation to finish.", severity="warning")
        elif self.running:
            self.notify("Stop the assessment and wait for its result before exiting.", severity="warning")
        else:
            self.exit()

    @on(OptionList.OptionSelected, "#navigation")
    def on_navigation_selected(self, event):
        if event.option_id == "exit":
            self.action_safe_exit()
        else:
            self.action_screen_tab(SUBSECTIONS[event.option_id][0][1], focus=False)

    def refresh_page(self, page):
        if page in {"resume", "history", "assets"}:
            self.refresh_history()
        if page == "dashboard":
            self.refresh_dashboard()
        if page == "doctor":
            self.workbench.query_one("#doctor-data", Static).update(describe_dependencies(dependency_status()))
        if page == "copilot":
            self.refresh_chat()
        if page == "dependencies":
            self.refresh_dependencies()

    def refresh_targets(self) -> None:
        selector = self.workbench.query_one("#target", Select)
        selection = selector.value
        try:
            config = load_config(self.config_path, allow_missing=True)
            selector.set_options([(f"{name} · {target.ip}", name) for name, target in config.targets.items()])
            if selection in config.targets:
                selector.value = selection
            self.workbench.query_one("#mode", Select).value = (
                config.preferences.mode if config.preferences.mode in ASSESSMENT_METHODS else Mode.FULL.value
            )
        except ConfigError:
            selector.set_options([])

    def refresh_dashboard(self):
        target = self.workbench.query_one("#dashboard-state", Static)
        recent = self.workbench.query_one("#dashboard-recent", Static)
        try:
            config = load_config(self.config_path, allow_missing=True)
            saved = report_paths(config.reports_dir)
            store = self._store() if config.sessions_path.is_file() else None
            rows = store.list() if store else []
            assets = {row["alias"] for row in store.assets()} if store else set()
            assets.update(config.targets)
            sample = rows[:5]
            views = [store.get(row["id"])["result"] or {} for row in sample]
            evidence = sum(len(evidence_sections(view)) for view in views)
            findings = sum(len(view.get("confirmed_findings") or ()) for view in views)
            advisories = sum(len(advisory_sections(view).rows) for view in views)
            incomplete = sum(row["status"] in {"pending", "running", "partial", "cancelled", "failed"} for row in rows)
            target.update(
                f"{self.readiness} · {self.version}\n"
                f"Known assets: {len(assets)}    Saved reports: {len(saved)}    Incomplete recent runs: {incomplete}\n"
                f"Latest {len(sample)} runs · Evidence: {evidence}    Confirmed findings: {findings}    Advisories: {advisories}\n"
            )
            recent.update("\n".join(
                f"{row['started_at'][:10]}   {row['alias']}   {label(row['status']).capitalize()}" for row in sample
            ) or "No saved assessments. Start with one authorized IP.")
        except LOCAL_ERRORS:
            target.update("Review the local settings or database. Stored assessment information is unavailable.")
            recent.update("")

    def refresh_reports(self) -> None:
        selector = self.workbench.query_one("#report-select", Select)
        selection = selector.value
        try:
            config = load_config(self.config_path, allow_missing=True)
            paths = report_paths(config.reports_dir)
            sessions = self._store().report_labels() if config.sessions_path.is_file() else {}
            options = []
            for path in paths:
                prefix, _, suffix = path.stem.rpartition("_")
                item = sessions.get(suffix)
                stamp = (item["started_at"][:19].replace("T", " ") if item else
                         datetime.fromtimestamp(path.stat().st_mtime, UTC).strftime("%Y-%m-%d %H:%M:%S"))
                if prefix.startswith("target_assessment"):
                    subject = item["alias"] if item else "Unlinked target"
                    kind = "Target"
                else:
                    subject = "Passive review"
                    kind = "Inventory"
                alias = subject if len(subject) <= 23 else subject[:22] + "…"
                options.append((f"{kind} · {stamp} · {alias}", str(path)))
            if selection not in {value for _, value in options}:
                selection = Select.BLANK
            selector.set_options(options)
            selector.value = selection
            if not paths and self.report_data is None:
                self.workbench.query_one("#report-data", Static).update("No saved reports in the configured directory.")
        except LOCAL_ERRORS:
            self.workbench.query_one("#report-data", Static).update("Reports are unavailable. Check the configured directory.")

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "update-channel":
            self.available_release = None
            self.workbench.query_one("#prepare-update", Button).disabled = True
        if event.select.id == "mode":
            if event.value is not Select.BLANK:
                self.workbench.query_one("#method-description", Label).update(MODE_DESCRIPTIONS[Mode(event.value)])
            port = self.workbench.query_one("#target-port", Input)
            port.display = event.value not in {"passive", "lab"}
            if not port.display:
                port.value = ""
        if event.select.id in {"target", "mode"}:
            self.sync_start_button()
        if event.value is Select.BLANK:
            return
        if event.select.id == "workspace-view":
            if event.value == "exit":
                self.action_safe_exit()
            else:
                self.action_screen_tab(SUBSECTIONS[event.value][0][1])
            event.select.clear()
            return
        if event.select.id == "report-select":
            self.load_report(Path(event.value))

    def on_input_submitted(self, event: Input.Submitted):
        if event.input.id == "history-filter":
            self.refresh_history()
        elif event.input.id in {"target-ip", "target-port"}:
            self.review_scope()
        elif event.input.id == "chat-input":
            self.ask_copilot()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        choice = event.button.id
        if choice and choice.startswith("go-"):
            page = choice.removeprefix("go-")
            self.action_screen_tab(page)
            if page == "reports" and self.session_id:
                self.open_current_report()
        elif choice == "result-new":
            self.reset_assessment_form()
        elif choice == "menu-new":
            self.clear_attachment()
            self.action_screen_tab("new")
        elif choice in {"choose-evidence", "choose-reference"}:
            self.choose_local_file(reference=choice == "choose-reference")
        elif choice == "attach-evidence":
            self.attach_evidence()
        elif choice == "result-next":
            self.action_screen_tab("recommendations")
        elif choice == "result-services":
            self.action_screen_tab("services")
        elif choice == "result-export":
            self.open_current_report()
            if self.report_data is None:
                self.notify("Run or resume an assessment before exporting.", severity="warning")
            else:
                self.advanced_report("export-html")
        elif choice == "execution-evidence":
            self.action_screen_tab("reports")
            self.open_current_report(snapshot_only=True)
        elif choice == "progress-copilot":
            self.action_screen_tab("copilot")
        elif choice == "open-device":
            self.action_screen_tab("siemens")
        elif choice == "resume-session":
            self.resume_session()
        elif choice == "decline-scope":
            self.decline_scope()
        elif choice in {"approve-check", "reject-check"}:
            self.record_decision(choice == "approve-check")
        elif choice in {"research-cache", "research-online"}:
            identifier = self.workbench.query_one("#research-id", Input).value
            source = ResearchSource(self.workbench.query_one("#research-source", Select).value)
            self.lookup_advisory(source, identifier, choice == "research-online")
        elif choice == "open-dependencies":
            self.action_screen_tab("dependencies")
        elif choice and choice.startswith("dependency-"):
            self.prepare_dependencies(choice.removeprefix("dependency-"))
        elif choice in {"check-updates", "prepare-update", "rollback-update"}:
            self.begin_update(choice)
        elif choice == "lab-assess":
            self.review_lab_assessment()
        elif choice == "lab-save":
            self.save_lab_evidence()
        elif choice in {"lab-run", "lab-compare"}:
            self.prepare_lab_action(choice)
        elif choice == "restart-update":
            if self.restart_entry and not (self.running or self.update_busy):
                self.exit(result=self.restart_entry)
        elif choice in {"current-report", "partial-report", "progress-report"}:
            if choice == "progress-report":
                self.action_screen_tab("reports")
            self.open_current_report(snapshot_only=choice == "partial-report")
        elif choice in {"raw-report", "locate-report", "export-json", "export-html", "export-csv"}:
            self.advanced_report(choice)
        elif choice == "review-scope":
            self.review_scope()
        elif choice in {"start", "start-saved"}:
            self.start_assessment()
        elif choice == "cancel":
            self.action_cancel_assessment()
        elif choice == "refresh":
            self.refresh_reports()
        elif choice == "save":
            self.save_target()
        elif choice == "ask":
            self.ask_copilot()

    def decline_scope(self):
        self.reviewed = None
        self.sync_start_button()
        self.workbench.query_one("#new-state", Static).update("Scope closed. No target activity was started.")
        self.action_screen_tab("new", remember=False)

    def reset_assessment_form(self):
        self.reviewed = None
        self.clear_attachment()
        form = self.workbench.query_one("#new")
        for field in form.query(Input):
            field.value = ""
        for field in form.query(TextArea):
            field.load_text("")
        for field in form.query(Checkbox):
            field.value = field.id == "firmware"
        form.query_one("#target", Select).clear()
        form.query_one("#mode", Select).value = Mode.FULL.value
        form.query_one("#assessment-options", Collapsible).collapsed = True
        form.query_one("#new-state", Static).update("")
        self.action_screen_tab("new")

    def _store(self):
        return SessionStore(load_config(self.config_path, allow_missing=True).sessions_path)

    def refresh_history(self):
        try:
            config = load_config(self.config_path, allow_missing=True)
            store = self._store() if config.sessions_path.is_file() else None
            rows = store.list() if store else []
            assets = store.assets() if store else []
            self.workbench.query_one("#resume-select", Select).set_options([
                (f"{row['started_at'][:19]} · {row['alias']} · {row['status']}", row["id"]) for row in rows
            ])
            filtered = store.list(alias=self.workbench.query_one("#history-filter", Input).value.strip()) if store else []
            self.workbench.query_one("#history-data", Static).update("\n".join(
                f"{row['started_at'][:19]} · {row['alias']} · {row['status']}" for row in filtered
            ) or "No assessments match this filter.")
            lines = [f"{row['alias']} · {row['sessions']} assessment(s)" for row in assets]
            lines.extend(f"{name} · {target.ip} · saved scope" for name, target in config.targets.items())
            self.workbench.query_one("#asset-overview", Static).update("\n".join(lines) or "No assessment assets yet.")
        except LOCAL_ERRORS:
            self.workbench.query_one("#history-data", Static).update("Assessment history is unavailable.")

    def resume_session(self):
        status = self.workbench.query_one("#resume-state", Static)
        if self.running:
            status.update("The current run is still active. Wait for it to finish before opening another session.")
            return
        try:
            selected = self.workbench.query_one("#resume-select", Select).value
            record = self._store().get(selected)
            self.session_id = selected
            self.current_target = record["alias"]
            self.current_state = session_state(record)
            self.active_report_status = record["status"]
            self.last_result = None
            self.render_result(record["result"])
            self.show_context(record["status"])
            self.show_progress_result(record["result"] or {"status": record["status"]}, resumed=True)
            self.action_screen_tab("progress")
        except LOCAL_ERRORS:
            status.update("Select an available saved session.")

    def record_decision(self, approved):
        status = self.workbench.query_one("#decision-data", Static)
        try:
            code = self.workbench.query_one("#decision-code", Select).value
            self._store().decide(self.session_id, code, approved)
            self.display_decisions()
        except LOCAL_ERRORS:
            status.update("Select a recommendation from a completed assessment.")

    def display_decisions(self):
        status = self.workbench.query_one("#decision-data", Static)
        try:
            decisions = self._store().decisions(self.session_id) if self.session_id else {}
            status.update("\n".join(
                f"{code} · {'manual review approved' if approved else 'rejected'}"
                for code, approved in decisions.items()
            ) or "No decisions recorded.")
        except LOCAL_ERRORS:
            status.update("Decisions are unavailable.")

    def load_report(self, path: Path, target=None):
        try:
            report = read_report(path)
            run_id = report.get("run_id")
            config = load_config(self.config_path, allow_missing=True)
            if not target and run_id and config.sessions_path.is_file():
                try:
                    target = self._store().get(run_id)["alias"]
                except ValueError:
                    pass
            self.show_report(report, path, target)
        except LOCAL_ERRORS + (TypeError, AttributeError, RecursionError):
            self.show_report(None)
            self.workbench.query_one("#report-data", Static).update("Unable to read this report.")

    def show_report(self, report, path=None, target=None):
        self.report_data = report
        operations = ((report or {}).get("assessment_state") or {}).get("operations") or ()
        self.workbench.query_one("#report-timeline", Static).update(
            render_sections((activity_section(operations),)) if operations else "")
        self.report_path = path
        self.report_target = target
        self.workbench.query_one("#report-tabs", TabbedContent).active = "report-summary"
        self.workbench.query_one("#report-advanced-data", Static).update("")
        content = self.workbench.query_one("#report-data", Static)
        content.update(render_sections(report_sections(report, target=target)) if report is not None
                       else "Choose a report or open the current assessment.")
        self.workbench.query_one("#report-scroll", VerticalScroll).scroll_home(animate=False)
        self.refresh_evidence()

    def refresh_evidence(self):
        container = self.workbench.query_one("#evidence-items", Vertical)
        container.remove_children()
        evidence = evidence_sections(self.report_data) if self.report_data is not None else ()
        self.workbench.query_one("#report-evidence-state", Static).update(
            "Expand an evidence record to see value, confidence and source." if evidence else
            "No detailed evidence recorded."
        )
        if evidence:
            container.mount(*(Collapsible(Static(section_body(section), markup=False), title=section.title)
                              for section in evidence))

    def open_current_report(self, *, snapshot_only=False):
        self.workbench.query_one("#report-select", Select).clear()
        if not snapshot_only and self.session_id and not self.running:
            try:
                view = self._store().get(self.session_id)["result"] or {}
                filename = view.get("report_path")
                if filename:
                    config = load_config(self.config_path, allow_missing=True)
                    path = next(p for p in report_paths(config.reports_dir) if p.name == filename)
                    self.load_report(path, self.current_target)
                    return
            except LOCAL_ERRORS + (StopIteration,):
                self.show_report(None)
                self.workbench.query_one("#report-data", Static).update("The saved report is unavailable.")
                return
        if self.current_state is not None:
            snapshot = {
                "status": "running" if self.running else self.active_report_status or "partial",
                "assessment_state": self.current_state,
                "siemens": self.current_state.get("siemens"),
                "identification": self.current_state.get("identification"),
                "industrial": self.current_state.get("industrial"),
                "limitations": ["This is an evidence snapshot. Final observations and report details may be incomplete."],
            }
            self.show_report(snapshot, target=self.current_target)
            self.workbench.query_one("#report-tabs", TabbedContent).active = "report-evidence"
            self.workbench.query_one("#evidence-scroll", VerticalScroll).focus()
        else:
            self.show_report(None)
            self.workbench.query_one("#report-data", Static).update("Run or resume an assessment to view its report.")

    def advanced_report(self, action):
        output = self.workbench.query_one("#report-advanced-data", Static)
        report = self.report_data
        if report is None:
            output.update("Select a report first.")
            return
        if action == "raw-report":
            output.update(json.dumps(report, indent=2, ensure_ascii=False))
            output.scroll_visible(animate=False)
            return
        if action == "locate-report":
            output.update(str(self.report_path) if self.report_path else "This snapshot has no saved report file.")
            return
        format_name = action.removeprefix("export-")

        def save(path):
            if path is None:
                return
            try:
                _, payload = export_report(report, format_name)
                with NamedTemporaryFile(dir=path.parent) as stream:
                    stream.write(payload)
                    stream.flush()
                    path.hardlink_to(stream.name)
            except LOCAL_ERRORS:
                output.update("Unable to export. Choose a new writable path.")
            else:
                output.update(f"Exported report to {path}")
                self.notify(f"Report exported to {path}")

        self.push_screen(ExportScreen(f"otsafe-report.{format_name}"), save)

    def refresh_dependencies(self, *, updates=False):
        panel = self.workbench.query_one("#dependency-inventory", DataTable)
        status = self.workbench.query_one("#dependency-status", Static)
        try:
            rows = dependencies.inspect(updates=updates)
        except (OSError, subprocess.SubprocessError) as error:
            status.update(f"Dependency check failed. {error}")
            return
        panel.clear()
        for row in rows:
            installed = Text(row["installed"] or "Missing",
                             style="#EAB308" if row["status"] != "installed" else "#22C55E")
            panel.add_row(row["name"], row["manager"], installed, row["approved_or_candidate"] or "—", key=row["name"])

    def prepare_dependencies(self, action):
        status = self.workbench.query_one("#dependency-status", Static)
        if self.dependencies_busy or self.update_busy or self.running or self.lab_busy:
            status.update("Wait for the current operation to finish.")
            return
        if action in {"check", "updates"}:
            self.refresh_dependencies(updates=action == "updates")
            status.update("Compared with approved Python versions and local Debian indexes." if action == "updates"
                          else "Capability and package checks refreshed.")
            return
        system = self.workbench.query_one("#dependency-system", Checkbox).value
        packages = self.workbench.query_one("#dependency-pick", SelectionList).selected
        try:
            names = dependencies.select(action, packages if action in {"selected", "repair"} else (), allow_system=system)
        except (dependencies.DependencyError, OSError, subprocess.SubprocessError) as error:
            status.update(str(error))
            return
        if not names:
            status.update("No missing or incompatible packages in the selected tier.")
            return

        def approved(confirmed):
            if confirmed:
                self.dependencies_busy = True
                self.dependency_lines.clear()
                self.workbench.query_one("#dependency-log", Static).update("")
                status.update("Applying approved dependency changes…")
                self.run_dependencies(names, system, action == "repair")
            else:
                status.update("Dependency changes declined.")

        self.push_screen(OfflineReview(dependencies.selection_summary(names),
                                      title="Approve dependency downloads and changes", approve="Download and apply"), approved)

    def display_dependency_log(self, line):
        self.dependency_lines.append(line)
        self.workbench.query_one("#dependency-log", Static).update("\n".join(self.dependency_lines))

    @work(thread=True, exclusive=True, group="dependencies", exit_on_error=False)
    def run_dependencies(self, names, system, repair):
        try:
            with dependencies.package_log(lambda line: self.call_from_thread(self.display_dependency_log, line)) as emit:
                dependencies.install(names, approved=True, system=system, repair=repair, emit=emit)
        except dependencies.AdministratorAuthenticationRequired:
            command = dependencies.terminal_install_command(names, repair=repair)
            self.call_from_thread(self.finish_dependencies,
                                  f"Use your operating system's sudo prompt in a separate terminal.\n{command}\n"
                                  "Afterward select Check dependencies.")
        except (dependencies.DependencyError, UpdateError, OSError, subprocess.SubprocessError) as error:
            self.call_from_thread(self.finish_dependencies, str(error))
        else:
            self.call_from_thread(self.finish_dependencies, "Dependency changes applied. Capability checks refreshed.")

    def finish_dependencies(self, message):
        self.dependencies_busy = False
        self.workbench.query_one("#dependency-status", Static).update(message)
        self.refresh_dependencies()
        self.refresh_page("doctor")

    @work(thread=True, exclusive=True, group="research", exit_on_error=False)
    def lookup_advisory(self, source, identifier, online):
        output = self.workbench.query_one("#research-data", Static)
        self.call_from_thread(output.update, "Looking up advisory metadata…")
        try:
            config = load_config(self.config_path, allow_missing=True)
            data = ResearchEngine(config.path.parent / "research-cache").lookup(source, identifier, online=online)
            sections = [Section(f"{identifier} · {label(data.get('availability')).capitalize()}", (
                "Public source records are references. Product and firmware applicability require verification.",
            ))]
            for record in data.get("records") or ():
                summary = record.get("summary") or "No summary supplied."
                notes = [summary, f"Source: {record.get('reference') or 'Unknown'}"]
                dates = [f"{name.capitalize()}: {record[name]}" for name in ("published", "modified") if record.get(name)]
                if dates:
                    notes.append(" · ".join(dates))
                if record.get("remediation"):
                    notes.append("Remediation: " + record["remediation"])
                if isinstance(record.get("epss"), (int, float)):
                    notes.append(f"EPSS estimate: {record['epss']:.1%}")
                if record.get("applicability"):
                    notes.append("Published applicability: " + ", ".join(record["applicability"][:6]))
                sections.append(Section(record.get("identifier") or identifier, tuple(notes)))
            message = render_sections(sections)
        except LOCAL_ERRORS:
            message = "Research is unavailable. Check the CVE identifier, selected source and connectivity."
        self.call_from_thread(output.update, message)

    def begin_update(self, action):
        if self.dependencies_busy or self.update_busy or (self.running and action != "check-updates"):
            self.notify("Wait for the current operation to finish.", severity="warning")
            return
        if action == "prepare-update" and self.available_release is None:
            return
        self.update_busy = True
        channel = self.workbench.query_one("#update-channel", Select)
        channel.disabled = True
        for button in ("check-updates", "prepare-update", "rollback-update", "restart-update"):
            self.workbench.query_one("#" + button, Button).disabled = True
        self.workbench.query_one("#update-progress", ProgressBar).update(progress=0)
        self.update_release(action, channel.value, self.available_release)

    @work(thread=True, group="updates", exit_on_error=False)
    def update_release(self, action, channel, release):
        status = self.workbench.query_one("#update-data", Static)
        progress = self.workbench.query_one("#update-progress", ProgressBar)
        self.call_from_thread(status.update, "Checking the official release feed…" if action == "check-updates"
                              else "Preparing managed installation…")
        restart = None
        try:
            if action == "check-updates":
                release = None
                platform = compatibility()
                release = check_release(installed_version(), channel)
                message = (f"Available {release.tag} · {platform}\n\n{release.notes}"
                           if release else f"No newer release in this channel. · {platform}")
            elif action == "rollback-update":
                rollback()
                restart = Installation.current().entry
                message = "Previous version restored. Restart the workbench to use it."
            else:
                install_release(release,
                                progress=lambda received, total: self.call_from_thread(
                                    lambda: progress.update(progress=100 * received / total)),
                                phase=lambda message: self.call_from_thread(status.update, message))
                restart = Installation.current().entry
                message = f"Installed {release.tag}. Restart the workbench to use it."
        except UpdateError as error:
            message = str(error)
        except (ValueError, OSError, tarfile.TarError):
            message = "Could not complete the update. Check connectivity, available space, or release integrity."
        self.call_from_thread(self.finish_update, action, release, restart, message)

    def finish_update(self, action, release, restart, message):
        self.update_busy = False
        self.available_release = release if action == "check-updates" else None
        self.restart_entry = restart or self.restart_entry
        self.workbench.query_one("#update-data", Static).update(message)
        self.workbench.query_one("#check-updates", Button).disabled = bool(self.restart_entry)
        self.workbench.query_one("#prepare-update", Button).disabled = self.available_release is None
        self.workbench.query_one("#rollback-update", Button).disabled = not Installation.current().has_previous()
        self.workbench.query_one("#restart-update", Button).disabled = self.restart_entry is None
        self.workbench.query_one("#update-channel", Select).disabled = bool(self.restart_entry)

    def prepare_lab_action(self, action):
        if self.lab_busy or self.dependencies_busy:
            return
        adapter = self.workbench.query_one("#lab-adapter", Select).value

        def start(approved):
            if not approved or self.lab_busy:
                return
            self.lab_busy = True
            if action == "lab-run":
                self.lab_record = None
                self.workbench.query_one("#lab-save", Button).disabled = True
                self.workbench.query_one("#lab-assess", Button).disabled = True
            self.workbench.query_one("#lab-run", Button).disabled = True
            self.workbench.query_one("#lab-compare", Button).disabled = True
            self.run_lab_action(action, adapter, self.workbench.query_one("#lab-manifest", Input).value,
                                self.workbench.query_one("#lab-evidence", Input).value)

        if action == "lab-run" and adapter in EXTERNAL_ADAPTERS:
            item = EXTERNAL_ADAPTERS[adapter]
            self.push_screen(OfflineReview(
                f"{item.title}\n{item.operation}\n"
                "Scope: 127.0.0.1 on an ephemeral port. Synthetic data, read-only diagnostics. "
                "The simulator stops after collection.",
                title="Review simulator scope", approve="Start loopback lab",
            ), start)
        else:
            start(True)

    @work(thread=True, group="lab", exit_on_error=False)
    def run_lab_action(self, action, adapter, manifest, evidence):
        status = self.workbench.query_one("#lab-data", Static)
        self.call_from_thread(status.update, "Validating lab evidence…")
        saved = None
        try:
            if action == "lab-run":
                report = run_lab(adapter)
                if report["result"] == "passed":
                    saved = report
                record = report["evidence"]["records"][0]
                title = "Validation passed" if saved else "Ground truth mismatch"
                sections = [Section(f"{title} · isolated loopback", (
                    record["reference"], "Simulator stopped and temporary files removed.",
                ), ("Field", "Recorded value"), tuple(
                    (key.replace("_", " ").capitalize(), value) for key, value in record["fields"].items()
                ))]
                if (benchmark := report.get("benchmark")) is not None:
                    sections.insert(0, Section(report["device_name"], (
                        f"{benchmark['correct']}/{benchmark['expected']} ground-truth fields matched · "
                        f"{benchmark['missing']} missing · {benchmark['incorrect']} incorrect · {benchmark['duration_ms']:.0f} ms",
                    )))
                output = render_sections(sections)
            else:
                report = compare_recordings(Path(manifest).expanduser(), Path(evidence).expanduser())
                output = render_sections((Section(f"Remote recorded evidence · {report['result']}", (
                    "Compared local files. No device connection was made.",
                ), ("Field", "Expected", "Recorded", "Result"), tuple(
                    (item["field"].replace("_", " "), item["expected"], item["actual"] or "Unknown",
                     item["status"]) for item in report["checks"]
                )),))
        except (ValueError, OSError, TypeError, KeyError) as error:
            output = str(error) if isinstance(error, ValueError) else "Unable to validate the selected lab evidence."
        self.call_from_thread(status.update, output)
        self.call_from_thread(self.finish_lab, saved)

    def save_lab_evidence(self):
        record = self.lab_record
        if not record:
            return

        def save(path):
            if path is not None:
                try:
                    save_record(path, record)
                except (ValueError, OSError):
                    self.notify("Choose a new writable evidence path.", severity="warning")
                else:
                    self.notify("Synthetic evidence saved.")

        self.push_screen(ExportScreen("otsafe-lab-evidence.json"), save)

    def finish_lab(self, saved):
        self.lab_busy = False
        if saved is not None:
            self.lab_record = saved
            self.workbench.query_one("#lab-save", Button).disabled = False
            self.workbench.query_one("#lab-assess", Button).disabled = False
        self.workbench.query_one("#lab-run", Button).disabled = False
        self.workbench.query_one("#lab-compare", Button).disabled = False

    def review_lab_assessment(self):
        if self.running or self.lab_busy or self.update_busy or self.dependencies_busy or self.lab_record is None:
            self.notify("Wait for the current operation to finish.", severity="warning")
            return
        record = self.lab_record
        target = record["evidence"]["target"]
        name = record.get("device_name", f"lab-{record['adapter']}")
        alias = ("lab-" + "-".join(piece.casefold() for piece in name.replace("(", "").replace(")", "").split())
                 if "device_name" in record else name)
        plan = propose(target, Mode.FULL, offline=True, selected_evidence=True, name=alias)
        catalog = self.workbench.query_one("#lab-catalog", Input).value.strip()

        def start(approved):
            if not approved or self.running or self.lab_busy or self.update_busy or self.dependencies_busy:
                return
            try:
                config = load_config(self.config_path, allow_missing=True)
            except ConfigError as error:
                self.notify(str(error), severity="error")
                return
            request = plan.authorize(True)
            if catalog:
                request = replace(request, industrial_catalog=Path(catalog).expanduser())
            self.begin_assessment(request, config, lab_record=record)

        self.push_screen(OfflineReview(
            f"{name} · synthetic loopback evidence.\n"
            f"{describe(plan)}\nThe workbench will save a session and report."
        ), start)

    def refresh_chat(self):
        widget = self.workbench.query_one("#chat-answer", Static)
        if self.session_id is None:
            widget.update("Run or resume an assessment to ask questions about its evidence.")
            return
        try:
            rows = self._store().conversation(self.session_id)
            output = Text()
            for row in rows:
                if output:
                    output.append("\n\n")
                output.append(CHAT[Question(row["topic"])] + "\n", style="bold #5EEAD4")
                output.append(row["explanation"])
                if row["evidence_ids"]:
                    output.append("\nEvidence: " + ", ".join(f"#{value}" for value in row["evidence_ids"]),
                                  style="#94A3B8")
                if row["follow_up"]:
                    output.append("\nFollow-up: " + ", ".join(label(item) for item in row["follow_up"]),
                                  style="#94A3B8")
            widget.update(output if output else "Choose a suggested question or enter a supported topic below.")
            self.workbench.query_one("#chat-scroll", VerticalScroll).scroll_end(animate=False)
        except LOCAL_ERRORS:
            widget.update("The local conversation is unavailable.")

    def ask_copilot(self) -> None:
        widget = self.workbench.query_one("#chat-answer", Static)
        if self.current_state is None or self.session_id is None:
            widget.update("Run or resume an assessment before asking a question.")
            return
        field = self.workbench.query_one("#chat-input", Input)
        text = field.value.casefold().strip().rstrip("?")
        topic = next((topic for topic, title in CHAT.items()
                      if text in {topic.value, label(topic.value), title.casefold().rstrip("?")}), None)
        if not text:
            topic = Question(self.workbench.query_one("#chat-topic", Select).value)
        if topic is None:
            self.notify("Choose a suggested question or type identity, protocol, advisories or next steps.",
                        severity="warning")
            return
        try:
            store = self._store()
            previous = tuple(Question(row["topic"]) for row in store.conversation(self.session_id))
            store.remember(self.session_id, Copilot().ask(self.current_state, topic, previous))
            field.value = ""
            self.refresh_chat()
        except LOCAL_ERRORS:
            widget.update("The local session is unavailable.")

    def save_target(self) -> None:
        message = self.workbench.query_one("#config-state", Static)

        def value(field: str) -> str:
            return self.workbench.query_one(f"#asset-{field}", Input).value.strip()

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
                self.workbench.query_one("#asset-live", Checkbox).value, int(value("timeout")),
                self.workbench.query_one("#asset-public", Checkbox).value,
            )
            target = validate_target(name, registration)
            replace(config, targets=config.targets | {name: target}).store()
            message.update(f"Registered {name}.")
            self.refresh_targets()
            self.workbench.query_one("#target", Select).value = name
        except (ConfigError, ValueError) as error:
            message.update(str(error) if isinstance(error, ConfigError) else "Ports and budget must be integers.")

    def choose_local_file(self, *, reference=False):
        def selected(path):
            if path is None:
                return
            self.evidence_directory = path.parent
            if reference:
                self.workbench.query_one("#validation-reference", Input).value = str(path)
            else:
                editor = self.workbench.query_one("#selected-evidence", TextArea)
                existing = editor.text.splitlines()
                if str(path) not in existing:
                    editor.load_text("\n".join((*existing, str(path))))

        self.push_screen(EvidenceFilePicker(self.evidence_directory), selected)

    def clear_attachment(self):
        self.evidence_parent = None
        self.workbench.query_one("#attachment-context", Static).update("")

    def attach_evidence(self):
        status = self.workbench.query_one("#progress-state", Static)
        if self.running or not self.session_id:
            return
        try:
            record = self._store().get(self.session_id)
            if not (record["result"] or {}).get("report_path"):
                raise ConfigError("Open a completed assessment before attaching evidence.")
            config = load_config(self.config_path, allow_missing=True)
        except LOCAL_ERRORS:
            status.update("Open a completed assessment before attaching evidence.")
            return
        saved = config.targets.get(record["alias"])
        target = saved.ip if saved else self.current_target
        try:
            address = str(ip_address(target))
        except ValueError:
            address = ""
        self.evidence_parent = (record["id"], record["alias"])
        self.reviewed = None
        self.workbench.query_one("#assessment-options", Collapsible).collapsed = False
        self.workbench.query_one("#target-ip", Input).value = address
        self.workbench.query_one("#industrial-offline", Checkbox).value = True
        self.workbench.query_one("#public-advisories", Checkbox).value = False
        self.workbench.query_one("#selected-evidence", TextArea).load_text("")
        for field in ("validation-reference", "evidence-bundle", "pcap", "industrial-evidence", "identity-evidence",
                      "siemens-evidence", "siemens-advisories", "diagnostic-export", "industrial-catalog"):
            self.workbench.query_one(f"#{field}", Input).value = ""
        self.workbench.query_one("#inventory-sources", TextArea).load_text("")
        self.workbench.query_one("#pcap-synthetic", Checkbox).value = False
        self.workbench.query_one("#selected-simulated", Checkbox).value = False
        self.workbench.query_one("#attachment-context", Static).update(
            "Attaching evidence to the selected assessment. Use the original IP. The linked report is offline."
        )
        self.action_screen_tab("new")
        self.sync_start_button()

    def _ip_fields(self):
        return (
            self.workbench.query_one("#target-ip", Input).value.strip(),
            self.workbench.query_one("#target-port", Input).value.strip(),
            Mode(self.workbench.query_one("#mode", Select).value),
            self.workbench.query_one("#firmware", Checkbox).value,
            self.workbench.query_one("#review", Checkbox).value,
            self.workbench.query_one("#industrial-offline", Checkbox).value,
            self.workbench.query_one("#industrial-evidence", Input).value.strip(),
            tuple(line.strip() for line in self.workbench.query_one("#inventory-sources", TextArea).text.splitlines()
                  if line.strip()),
            self.workbench.query_one("#pcap", Input).value.strip(),
            self.workbench.query_one("#evidence-bundle", Input).value.strip(),
            tuple(line.strip() for line in self.workbench.query_one("#selected-evidence", TextArea).text.splitlines()
                  if line.strip()),
            self.workbench.query_one("#selected-simulated", Checkbox).value,
            self.workbench.query_one("#validation-reference", Input).value.strip(),
            self.evidence_parent,
            self.workbench.query_one("#public-advisories", Checkbox).value,
            tuple(self.workbench.query_one(f"#{field}", Input).value.strip()
                  for field in ("diagnostic-export", "identity-evidence", "siemens-evidence")),
        )

    def review_scope(self, *, show=True) -> None:
        status = self.workbench.query_one("#new-state", Static)
        self.reviewed = None
        try:
            ip, port, mode, firmware, configuration, offline, evidence, inventory, capture, bundle, selected, simulated, reference, parent, online, diagnostic_paths = fields = self._ip_fields()
            checks = tuple(check for checked, check in (
                (firmware, FollowUp.FIRMWARE_ADVISORIES), (configuration, FollowUp.CONFIGURATION_REVIEW),
            ) if mode is Mode.INTERACTIVE and checked)
            if offline and not (evidence or inventory or capture or bundle or selected or any(diagnostic_paths)):
                raise ConfigError("Select local evidence before starting an offline assessment.")
            if parent and (not offline or not selected):
                raise ConfigError("Attach at least one selected file in offline mode.")
            if selected and (bundle or evidence or inventory or capture):
                raise ConfigError("Use selected files or advanced evidence inputs in a single run.")
            if len(selected) > 12:
                raise ConfigError("Select up to twelve evidence files.")
            config = load_config(self.config_path, allow_missing=True)
            plan = propose(ip, mode, port=int(port) if port else None, allow_public=None, checks=checks, offline=offline,
                           public_advisories=online,
                           reuse_reviewed=not (selected or bundle or evidence or inventory or capture),
                           sources=config.sources, workspace=config.path.parent,
                           reviewed_evidence=preview_saved_evidence(config.sessions_path),
                           selected_evidence=(bool(inventory) or any(local_file_available(value) for value in (
                               *selected, bundle, evidence, capture, *diagnostic_paths,
                           ) if value)),
                           name=parent[1] if parent else None)
        except (ConfigError, ValueError) as error:
            message = str(error) if isinstance(error, ConfigError) else "Enter a valid TCP port."
            status.update(message)
            self.sync_start_button()
            return
        self.reviewed = (fields, plan)
        detail = f"\n{len(selected)} selected file(s) authorized for local parsing." if selected else ""
        if selected:
            detail += " PCAPNG or large captures may use installed TShark. Large captures use a bounded prefix."
        if reference:
            detail += " The separate engineering reference is used only for comparison."
        if parent:
            detail += " The original assessment is retained and linked."
        status.update("")
        requirements = self.workbench.query_one("#scope-requirements", Label)
        requirements.update(describe(plan).split("\n", 1)[-1] + detail)
        self.sync_start_button()
        if show:
            self.action_screen_tab("scope")
            self.workbench.query_one("#scope-scroll", VerticalScroll).scroll_home(animate=False)

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id in {"target-ip", "target-port", "industrial-evidence", "pcap", "evidence-bundle", "validation-reference",
                              "diagnostic-export", "identity-evidence", "siemens-evidence"}:
            self.sync_start_button()

    def on_text_area_changed(self, event: TextArea.Changed) -> None:
        if event.text_area.id in {"inventory-sources", "selected-evidence"}:
            self.sync_start_button()

    def on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        if event.checkbox.id in {"firmware", "review", "industrial-offline", "selected-simulated", "public-advisories"}:
            self.sync_start_button()

    def sync_start_button(self):
        start = self.workbench.query_one("#start", Button)
        if self.reviewed and self.reviewed[0] != self._ip_fields():
            self.reviewed = None
            self.workbench.query_one("#new-state", Static).update("Scope changed. Review it again before starting.")
        public = self.reviewed and self.reviewed[1].public
        overview = self.workbench.query_one("#scope-overview", Label)
        overview.set_class(bool(self.reviewed and not self.reviewed[1].summary["ready"]), "unavailable")
        if self.reviewed:
            scope = self.reviewed[1].summary
            if not scope["ready"]:
                message = ("UNAVAILABLE · Isolated Lab requirements unmet" if scope.get("lab_readiness")
                           else "UNAVAILABLE · No eligible acquisition source")
            elif scope.get("lab_readiness"):
                message = "Isolated Lab · fixed eight-port TCP scope"
            elif scope.get("tcp_ports"):
                message = f"{scope['target']} · TCP/{scope['tcp_ports'][0]} · one connection"
            elif scope.get("acquisition", {}).get("current_acquisition_available") is False:
                message = "No current acquisition source. Coverage may be empty."
            else:
                message = "Evidence review · no target connections planned."
            overview.update(f"{scope['target']}  ·  {MODE_LABELS[scope['mode']]}\n{message}")
        ready = bool(self.reviewed and self.reviewed[1].summary["ready"])
        start.label = ("Authorize public IP" if public else "Authorize and start") if ready else "Start unavailable"
        has_ip = self.workbench.query_one("#target-ip", Input).value.strip()
        saved = self.workbench.query_one("#target", Select).value is not Select.BLANK
        start.disabled = self.running or not ready
        saved_start = self.workbench.query_one("#start-saved", Button)
        saved_start.display = bool(saved and not has_ip and not self._ip_fields()[5])
        saved_start.disabled = self.running

    def start_assessment(self) -> None:
        if self.running or self.update_busy or self.dependencies_busy:
            return
        message = self.workbench.query_one("#new-state", Static)
        try:
            config = load_config(self.config_path, allow_missing=True)
            selection = self.workbench.query_one("#target", Select).value

            mode = Mode(self.workbench.query_one("#mode", Select).value)
            checks = tuple(check for check, widget in (
                (FollowUp.FIRMWARE_ADVISORIES, "#firmware"), (FollowUp.CONFIGURATION_REVIEW, "#review"),
            ) if mode is Mode.INTERACTIVE and self.workbench.query_one(widget, Checkbox).value)
            fields = self._ip_fields()
            if fields[0]:
                if self.reviewed is None or self.reviewed[0] != fields:
                    self.workbench.query_one("#start", Button).label = "Start assessment"
                    raise ConfigError("Review the current IP scope before authorizing it.")
                # Recheck source availability before accepting the reviewed scope.
                self.review_scope(show=False)
                if self.reviewed is None or not self.reviewed[1].summary["ready"]:
                    return
                request = self.reviewed[1].authorize(True)
                self.reviewed = None
                self.sync_start_button()
            elif selection is not Select.BLANK and not fields[5]:
                request = config.request(selection, mode, checks)
            else:
                raise ConfigError("Enter a target IP or select a saved authorized target.")
            identity = self.workbench.query_one("#identity-evidence", Input).value.strip()
            if identity:
                request = replace(request, identity_evidence=Path(identity).expanduser().resolve())
            siemens = self.workbench.query_one("#siemens-evidence", Input).value.strip()
            catalog = self.workbench.query_one("#siemens-advisories", Input).value.strip()
            advisory = self.workbench.query_one("#advisory-catalog", Input).value.strip()
            capture = self.workbench.query_one("#pcap", Input).value.strip()
            diagnostic = self.workbench.query_one("#diagnostic-export", Input).value.strip()
            industrial = self.workbench.query_one("#industrial-evidence", Input).value.strip()
            industrial_catalog = self.workbench.query_one("#industrial-catalog", Input).value.strip()
            request = replace(
                request, capture=Path(capture).expanduser().resolve() if capture else None,
                capture_synthetic=self.workbench.query_one("#pcap-synthetic", Checkbox).value,
                diagnostic_export=Path(diagnostic).expanduser().resolve() if diagnostic else None,
                industrial_evidence=(Path(industrial).expanduser().resolve(),) if industrial else (),
                inventory=fields[7],
                evidence_bundle=Path(fields[9]).expanduser() if fields[9] else None,
                evidence_files=tuple(Path(path) for path in fields[10]), evidence_simulated=fields[11],
                engineering_reference=Path(fields[12]).expanduser() if fields[12] else None,
                industrial_catalog=Path(industrial_catalog).expanduser().resolve() if industrial_catalog else None,
                siemens_evidence=(Path(siemens).expanduser().resolve(),) if siemens else (),
                siemens_advisories=Path(catalog).expanduser().resolve() if catalog else None,
                advisory_catalog=Path(advisory).expanduser().resolve() if advisory else None,
            )
        except ConfigError as error:
            message.update(str(error))
            return
        message.update("")
        parent = self.evidence_parent[0] if self.evidence_parent else None
        self.clear_attachment()
        self.begin_assessment(request, config, parent=parent)

    def begin_assessment(self, request, config, *, lab_record=None, parent=None):
        self.cancelled.clear()
        self.running = True
        self.last_result = None
        self.session_id = None
        self.current_state = None
        self.active_report_status = None
        self.current_target = request.target
        self.operations = {}
        self.execution_started = monotonic()
        self.execution_method = MODE_LABELS[request.mode]
        self.workbench.query_one("#execution-log", ActivityTable).clear()
        self.workbench.query_one("#execution-counts", Label).update("No engine operations recorded yet.")
        self.workbench.query_one("#execution-current", Label).update("PENDING · Scope validation")
        self.workbench.query_one("#execution-progress", ProgressBar).update(total=None, progress=0)
        self.update_execution_clock()
        self.workbench.query_one("#decision-code", Select).set_options([])
        self.workbench.query_one("#decision-data", Static).update("")
        self.workbench.query_one("#chat-answer", Static).update("Waiting for evidence from the current assessment.")
        self.show_context("running")
        self.action_screen_tab("execution")
        self.sync_start_button()
        self.workbench.query_one("#cancel", Button).disabled = False
        self.show_progress_result({"status": "running"})
        self.render_result({})
        self.run_assessment(request, config.reports_dir, config.sessions_path, lab_record, parent)

    @work(thread=True, exit_on_error=False)
    def run_assessment(self, request, output_dir, sessions_path, lab_record=None, parent=None) -> None:
        def execute(scoped_request):
            return execute_session(
                assess_target, scoped_request, SessionStore(sessions_path),
                output_dir=output_dir, cancelled=self.cancelled.is_set, parent=parent,
                emit=lambda event: self.call_from_thread(self.display_event, event),
            )

        try:
            if lab_record is None:
                result = execute(request)
            else:
                with TemporaryDirectory(prefix="otsafe-assessment-") as directory:
                    evidence = Path(directory) / "lab.json"
                    save_record(evidence, lab_record)
                    result = execute(replace(request, industrial_evidence=(evidence,)))
        except Exception:
            self.call_from_thread(self.display_error)
        else:
            self.call_from_thread(self.display_result, result)

    def show_context(self, status):
        target = self.current_target or "No assessment open"
        self.context = f"{target} · {status}"
        if self.workbench.query_one("#pages", ContentSwitcher).current not in {"new", "scope"}:
            self.workbench.query_one("#workspace-context", Static).update(self.context)

    def update_execution_clock(self):
        if self.running and self.execution_started is not None:
            elapsed = monotonic() - self.execution_started
            self.workbench.query_one("#execution-status", Label).update(
                f"{self.current_target}  ·  {self.execution_method}  ·  {elapsed:.1f} s"
            )

    def display_event(self, event) -> None:
        self.session_id = event.run_id
        if event.assessment_state is not None:
            self.current_state = event.assessment_state
        self.show_context(event.status)
        if event.total:
            self.workbench.query_one("#execution-progress", ProgressBar).update(
                total=event.total, progress=event.completed or 0
            )
        if event.operation:
            row = event.operation
            self.operations[row["id"]] = row
            operations = tuple(self.operations.values())
            self.workbench.query_one("#execution-log", ActivityTable).update_activity(operations)
            counts = {status: sum(item["status"] == status for item in operations)
                      for status in ("completed", "running", "skipped", "failed", "unavailable")}
            self.workbench.query_one("#execution-counts", Label).update(
                f"DONE {counts['completed']}   RUNNING {counts['running']}   SKIPPED {counts['skipped']}   "
                f"FAILED {counts['failed']}   UNAVAILABLE {counts['unavailable']}"
            )
            if not self.cancelled.is_set():
                status = "DONE" if row["status"] == "completed" else row["status"].upper()
                self.workbench.query_one("#execution-current", Label).update(f"{status} · {row['tool']} · {row['description']}")

    def action_cancel_assessment(self) -> None:
        if self.running:
            self.cancelled.set()
            self.workbench.query_one("#cancel", Button).disabled = True
            self.workbench.query_one("#execution-current", Label).update("Cancellation requested. Waiting for the engine.")

    def _finished(self) -> None:
        self.running = False
        self.sync_start_button()
        self.workbench.query_one("#cancel", Button).disabled = True

    def display_error(self) -> None:
        self._finished()
        self.show_context("failed")
        self.show_progress_result({"status": "failed"})
        self.workbench.query_one("#result-note", Label).update("The engine returned no assessment result.")
        self.action_screen_tab("progress", focus=self.screen is self.workbench)

    def display_result(self, result) -> None:
        self._finished()
        self.last_result = result
        self.session_id = result.run.run_id
        self.current_state = result.assessment_state
        self.active_report_status = result.run.status
        self.show_context(result.run.status)
        view = result_view(result)
        self.show_progress_result(view)
        self.render_result(view)
        self.refresh_reports()
        self.action_screen_tab("progress", focus=self.screen is self.workbench)

    def show_progress_result(self, view, *, resumed=False):
        state = view.get("assessment_state") or self.current_state or {}
        metrics = result_metrics(view | {"assessment_state": state})
        self.workbench.query_one(MetricGrid).update_metrics(metrics)
        self.workbench.query_one("#progress-state", Label).update(
            f"{self.current_target or 'Saved assessment'}  ·  {metrics['method']}  ·  {metrics['execution']}"
        )
        self.workbench.query_one("#result-note", Label).update(" ".join(metrics["explanation"]))
        operations = state.get("operations") or ()
        tools = tuple(dict.fromkeys(row["tool"] for row in operations
                                   if row["status"] == "completed" and row["tool"] != "OT Safe"))
        summary = "Completed · " + " / ".join(tools) if tools else "No acquisition tool completed."
        self.workbench.query_one("#result-activity", Label).update(summary if operations else "")

    @on(DataTable.RowHighlighted, "#services-table")
    def highlight_service(self, event):
        for details in self.workbench.query("#services-data").results(Label):
            details.update(event.data_table.description(event.row_key.value))

    @on(DataTable.RowSelected, "#quick-services")
    def open_service(self, event):
        table = self.workbench.query_one("#services-table", ServiceTable)
        if event.row_key.value not in table.endpoints:
            return
        table.move_cursor(row=table.get_row_index(event.row_key), animate=False)
        self.action_screen_tab("services")

    def render_result(self, view):
        view = view or {}
        rows = service_rows(view)
        for id in ("#services-table", "#quick-services"):
            self.workbench.query_one(id, ServiceTable).update_services(rows)
        self.workbench.query_one("#quick-services", ServiceTable).display = bool(rows)
        self.workbench.query_one("#services-data", Label).update("Select a service to show evidence confidence."
                                                                if rows else "No scoped endpoint observations.")
        state = view.get("assessment_state") or self.current_state or {}
        findings = tuple((row.get("title") or row.get("evidence") or "Recorded finding",)
                         for row in view.get("confirmed_findings", ()))
        advisories = advisory_sections(view | {"assessment_state": state})
        self.workbench.query_one("#findings-data", Static).update(render_sections((
            Section("Confirmed findings", () if findings else ("No confirmed findings recorded.",),
                    ("Finding",), findings),
            Section(advisories.title, advisories.paragraphs, advisories.columns[:2],
                    tuple(row[:2] for row in advisories.rows)),
        )))
        fields = (view.get("industrial") or {}).get("fields") or {}
        identity = tuple((label(key).capitalize(), label(row.get("value")), label(row.get("status")))
                         for key, row in fields.items() if key in {
                             "manufacturer", "product_family", "hardware_model", "firmware", "security_configuration",
                         })
        siemens = (view.get("siemens") or {}).get("fields") or {}
        if siemens:
            identity += tuple((title, label(siemens[key].get("value")), label(siemens[key].get("status")))
                              for title, key in (("Siemens family", "product_family"), ("Model", "product_model"),
                                                 ("Firmware", "firmware_version"))
                              if key in siemens)
        self.workbench.query_one("#siemens-data", Static).update(render_sections((
            Section("Device information", () if identity else ("Device identity is unknown.",),
                    ("Field", "Recorded value", "Status"), identity),
        )))
        recommendations = self.workbench.query_one("#recommendations-data", Vertical)
        recommendations.remove_children()
        recommendations.mount(*recommendation_cards(view | {"assessment_state": state}))
        self.workbench.query_one("#decision-code", Select).set_options([
            (item["code"].replace("_", " ").capitalize(), item["code"]) for item in view.get("recommendations", ())
        ])
        self.display_decisions()
        self.refresh_chat()
