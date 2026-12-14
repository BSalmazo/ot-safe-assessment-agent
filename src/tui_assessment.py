"""Structured terminal widgets for the assessment workflow."""
from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Grid, Vertical
from textual.widgets import DataTable, Label

from .operator_result import BASIS, recommended_actions
from .report_view import label


ACCENT = "#5EEAD4"
SECONDARY = "#94A3B8"
SUCCESS = "#22C55E"
WARNING = "#EAB308"
ERROR = "#EF4444"

METRICS = (
    ("Ports checked", "checked"), ("Open ports", "open"), ("OT candidates", "industrial"),
    ("Verified protocol", "protocols"), ("Device identity", "identity"), ("Advisory review", "advisories"),
    ("Confirmed finding", "findings"), ("Coverage", "coverage"), ("Duration", "duration"),
)
OPERATION_STATUS = {
    "completed": ("DONE", SUCCESS), "running": ("RUNNING", ACCENT), "pending": ("PENDING", SECONDARY),
    "skipped": ("SKIPPED", SECONDARY), "failed": ("FAILED", ERROR), "unavailable": ("UNAVAILABLE", WARNING),
}
CONFIDENCE = {
    "recorded_exchange": ("Verified", SUCCESS),
    "decoder_observation": ("Decoder only", ACCENT),
    "external_probe_claim": ("Imported claim", WARNING),
    "port_hint": ("Hypothesis", WARNING),
}


class MetricGrid(Grid):
    def compose(self) -> ComposeResult:
        for title, key in METRICS:
            with Vertical(classes="metric"):
                yield Label(Text(title, no_wrap=True, overflow="ellipsis"), classes="metric-label")
                yield Label("N/A", id=f"metric-{key}", classes="metric-value", markup=False)

    def update_metrics(self, values):
        for _, key in METRICS:
            value = str(values[key])
            if key == "coverage":
                value = (value.replace(" approved TCP ports reported", " TCP ports")
                         .replace(" scoped endpoints observed", " endpoints")
                         .replace("Coverage unavailable", "Unavailable")
                         .replace("Documentary evidence only", "Documentary")
                         .replace("No scoped observations", "No observations"))
            widget = self.query_one(f"#metric-{key}", Label)
            widget.update(Text(value, no_wrap=True, overflow="ellipsis"))
            widget.set_class(value in {"N/A", "Not assessed", "Unavailable", "Not verified", "Unknown"}, "muted")


class ServiceTable(DataTable):
    def __init__(self, *, compact=False, **kwargs):
        super().__init__(cursor_type="row", zebra_stripes=True, **kwargs)
        self.compact = compact
        self.endpoints = {}

    def on_mount(self):
        for name, width in (("Endpoint", 10), ("State", 11), ("Protocol candidate", 18), ("Confidence", 13)):
            self.add_column(name, width=width)

    def update_services(self, rows):
        self.clear()
        self.endpoints = {
            f"{row['port']}/{row['transport']}": row for row in rows
        }
        endpoints = list(self.endpoints.items())
        if self.compact:
            endpoints.sort(key=lambda item: (
                not any(state["state"] == "open" for state in item[1]["states"]),
                not bool(item[1]["candidates"]),
            ))
        for endpoint, row in endpoints:
            observed = {item["state"] for item in row["states"]}
            state = "Mixed" if {"open", "closed"} <= observed or {"open", "refused"} <= observed else (
                "Open" if "open" in observed else "Closed" if observed & {"closed", "refused"} else
                "Traffic" if "recorded_traffic" in observed else label(sorted(observed)[0]).capitalize()
            )
            strongest = row["candidates"][0] if row["candidates"] else None
            protocol = label(strongest["application"]) if strongest else "Unknown"
            confidence, color = CONFIDENCE.get(strongest["basis"] if strongest else None, ("Unknown", SECONDARY))
            protocol = Text(protocol, no_wrap=True, overflow="ellipsis")
            self.add_row(endpoint, Text(state, style=SUCCESS if state == "Open" else SECONDARY),
                         protocol, Text(confidence, style=color), key=endpoint)

    def description(self, endpoint):
        row = self.endpoints.get(endpoint)
        if not row:
            return ""
        states = ", ".join(dict.fromkeys("closed" if item["state"] == "refused" else label(item["state"])
                                         for item in row["states"]))
        candidates = "; ".join(dict.fromkeys(
            f"{label(c['application'])} · {BASIS.get(c['basis'], label(c['basis']))}" for c in row["candidates"]
        )) or "Protocol unknown"
        return f"{endpoint} · {states} · {label(row['classification'])}\n{candidates}"


class ActivityTable(DataTable):
    def on_mount(self):
        self.zebra_stripes = True
        self.cursor_type = "row"
        self.add_column("Status", width=11)
        self.add_column("Tool / operation", width=35)
        self.add_column("Time", width=6)

    def update_activity(self, operations):
        self.clear()
        for row in operations:
            elapsed = row.get("elapsed_ms")
            name = row["tool"] + " · " + row["description"]
            status, color = OPERATION_STATUS.get(row["status"], (row["status"].upper(), SECONDARY))
            self.add_row(Text(status, style=color), Text(name, no_wrap=True, overflow="ellipsis"),
                         f"{elapsed / 1000:.1f}s" if elapsed is not None else "—")


RECOMMENDATIONS = {
    "Establish coverage": ("High", "Integrated · attach evidence"),
    "Review exposure": ("High", "Manual review"),
    "Verify protocols": ("Medium", "Integrated · attach evidence"),
    "Verify identity": ("Medium", "Integrated · attach evidence"),
    "Review advisories": ("Medium", "Manual review"),
}


class RecommendationCard(Vertical):
    def __init__(self, title, observation, action):
        super().__init__(classes="recommendation")
        self.title = title
        self.observation = observation
        self.recommendation = action

    def compose(self) -> ComposeResult:
        priority, availability = RECOMMENDATIONS[self.title]
        yield Label(f"{priority.upper()}  {self.title}  ·  {availability}", classes="recommendation-title", markup=False)
        yield Label(self.observation, classes="status", markup=False)
        yield Label(self.recommendation, markup=False)
        requirement = {
            "Establish coverage": "Evidence: target-bound inventory or approved monitor export",
            "Review exposure": "Evidence: approved access policy and expected services",
            "Verify protocols": "Evidence: authorized capture or protocol-monitor export",
            "Verify identity": "Evidence: current engineering export",
            "Review advisories": "Evidence: public product identifier and verified firmware",
        }[self.title]
        yield Label(requirement, classes="status", markup=False)


def recommendation_cards(view):
    sections = recommended_actions(view)
    return [RecommendationCard(*row) for row in sections.rows] or [
        Label("Run or open an assessment to see relevant actions.", classes="status")
    ]
