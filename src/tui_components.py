"""Small reusable Textual views for the terminal workbench."""
from pathlib import Path

from rich.console import Group
from rich.table import Table
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, DirectoryTree, Input, OptionList, Static, TabbedContent

from .report_view import Section


def section_body(section: Section):
    paragraphs = [Text(paragraph) for paragraph in section.paragraphs]
    if section.rows:
        table = Table(box=None, pad_edge=False, header_style="bold #a6c8d3", padding=(0, 1))
        for column in section.columns:
            table.add_column(column, overflow="fold")
        for row in section.rows:
            table.add_row(*(Text(cell) for cell in row))
        paragraphs.append(table)
    return Group(*paragraphs)


def render_sections(sections):
    blocks = []
    for section in sections:
        if blocks:
            blocks.append(Text(""))
        blocks.extend((Text(section.title, style="bold #84d9d4"), section_body(section)))
    return Group(*blocks)


class Navigation(OptionList):
    BINDINGS = [Binding("right", "open_workspace", show=False)]

    def action_cursor_up(self):
        if self.highlighted is None or self.highlighted > 0:
            super().action_cursor_up()

    def action_cursor_down(self):
        if self.highlighted is None or self.highlighted + 1 < self.option_count:
            super().action_cursor_down()

    def action_open_workspace(self):
        self.app.focus_selected_page()


class ReportScroll(VerticalScroll):
    BINDINGS = [
        Binding("left", "shift_tab(-1)", show=False),
        Binding("right", "shift_tab(1)", show=False),
    ]

    def action_shift_tab(self, direction):
        tabs = self.app.query_one("#report-tabs", TabbedContent)
        pages = ("report-summary", "report-evidence", "report-advanced")
        active = pages.index(tabs.active)
        next_page = pages[max(0, min(len(pages) - 1, active + direction))]
        tabs.active = next_page
        selector = {
            "report-summary": "#report-scroll",
            "report-evidence": "#evidence-scroll",
            "report-advanced": "#advanced-scroll",
        }[next_page]
        self.app.call_after_refresh(self.app.query_one(selector).focus)


class HelpScreen(ModalScreen[None]):
    BINDINGS = [Binding("escape,f1", "close", show=False)]
    CSS = """
    HelpScreen { align: center middle; background: $background 80%; }
    HelpScreen > Vertical { width: 62; max-width: 95%; height: auto; max-height: 95%; padding: 1 2; background: $panel; }
    HelpScreen VerticalScroll { height: auto; max-height: 16; margin-bottom: 1; }
    """
    def __init__(self, hint: str):
        super().__init__()
        self.hint = hint

    def compose(self) -> ComposeResult:
        with Vertical():
            yield Static("Keyboard help", classes="section")
            with VerticalScroll():
                yield Static(
                    self.hint + "\n\n"
                    "↑/↓ move in lists. Enter opens the selection. ←/→ switch tabs.\n"
                    "Tab and Shift+Tab move focus. Page Up/Down scroll a focused view.\n"
                    "Home/End jump to boundaries. Esc goes back or closes a dialog.\n"
                    "Esc focuses the sidebar. Right enters the selected workspace.\n"
                    "Ctrl+N opens Assessment. "
                    "Ctrl+R opens Reports. Ctrl+Q quits safely.",
                    markup=False,
                )
            yield Button("Close", id="close-help", variant="primary")

    def on_mount(self) -> None:
        self.query_one("#close-help", Button).focus()

    def action_close(self):
        self.dismiss()

    def on_button_pressed(self, event: Button.Pressed):
        self.dismiss()


class ExportScreen(ModalScreen[Path | None]):
    BINDINGS = [Binding("escape", "cancel", show=False)]
    CSS = """
    ExportScreen { align: center middle; background: $background 80%; }
    ExportScreen > Vertical { width: 66; max-width: 95%; height: auto; padding: 1 2; background: $panel; }
    """
    def __init__(self, filename: str):
        super().__init__()
        self.filename = filename

    def compose(self) -> ComposeResult:
        with Vertical():
            yield Static("Export report", classes="section")
            yield Static("Enter a new destination. Existing files are kept intact.", classes="status")
            yield Input(value=str(Path.cwd() / self.filename), id="export-path")
            yield Button("Save export", id="export-confirm", variant="primary")
            yield Button("Cancel", id="export-cancel")

    def on_mount(self):
        self.query_one("#export-path", Input).focus()

    def _confirm(self):
        value = self.query_one("#export-path", Input).value.strip()
        if value:
            self.dismiss(Path(value).expanduser())

    def on_input_submitted(self, event: Input.Submitted):
        self._confirm()

    def on_button_pressed(self, event: Button.Pressed):
        if event.button.id == "export-confirm":
            self._confirm()
        else:
            self.dismiss(None)

    def action_cancel(self):
        self.dismiss(None)


class OfflineReview(ModalScreen[bool]):
    BINDINGS = [Binding("escape", "decline", show=False)]
    CSS = """
    OfflineReview { align: center middle; background: $background 80%; }
    OfflineReview > Vertical { width: 61; max-width: 95%; height: auto; padding: 1 2; background: $panel; }
    """
    def __init__(self, summary: str, *, title="Review synthetic evidence", approve="Analyze and save"):
        super().__init__()
        self.summary = summary
        self.title_text = title
        self.approve_text = approve

    def compose(self) -> ComposeResult:
        with Vertical():
            yield Static(self.title_text, classes="section")
            yield Static(self.summary, markup=False)
            yield Button(self.approve_text, id="approve-offline", variant="primary")
            yield Button("Decline", id="decline-offline")

    def on_mount(self):
        self.query_one("#decline-offline", Button).focus()

    def action_decline(self):
        self.dismiss(False)

    def on_button_pressed(self, event: Button.Pressed):
        self.dismiss(event.button.id == "approve-offline")


class EvidenceFilePicker(ModalScreen[Path | None]):
    BINDINGS = [Binding("escape", "cancel", show=False)]
    CSS = """
    EvidenceFilePicker { align: center middle; background: $background 80%; }
    EvidenceFilePicker > Vertical { width: 76; max-width: 95%; height: 75%; padding: 1 2; background: $panel; }
    EvidenceFilePicker DirectoryTree { height: 1fr; }
    """

    def __init__(self, directory: Path):
        super().__init__()
        self.directory = directory

    def compose(self) -> ComposeResult:
        with Vertical():
            yield Static("Select a local evidence file")
            yield DirectoryTree(self.directory, id="evidence-file-tree")
            yield Button("Cancel", id="file-picker-cancel")

    def on_mount(self):
        self.query_one(DirectoryTree).focus()

    def on_directory_tree_file_selected(self, event: DirectoryTree.FileSelected):
        self.dismiss(event.path)

    def on_button_pressed(self, event: Button.Pressed):
        if event.button.id == "file-picker-cancel":
            self.action_cancel()

    def action_cancel(self):
        self.dismiss(None)
