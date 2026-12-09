"""Shared exports from sanitized assessments."""
import csv
from html import escape
from io import StringIO
import json


def _cell(value):
    text = str(value if value is not None else "")
    if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")):
        return "'" + text
    return text


def export_report(report: dict, format_name: str) -> tuple[str, bytes]:
    if format_name == "json":
        return "application/json", json.dumps(report, indent=2, ensure_ascii=False).encode()
    if format_name == "csv":
        stream = StringIO(newline="")
        writer = csv.writer(stream)
        writer.writerow(["section", "field", "value", "confidence", "source"])

        def row(*values):
            writer.writerow([_cell(value) for value in values])

        for key in ("run_id", "target_ref", "alias", "status", "started_at", "updated_at", "origin", "profile", "mode", "stop_reason"):
            if key in report:
                row("assessment", key, report[key], "", "")
        for item in report.get("observations", []):
            row("tcp", item.get("port"), item.get("state"), item.get("confidence"), item.get("origin"))
        for item in (report.get("assessment_state") or {}).get("facts", []):
            row("evidence", item.get("field"), item.get("value"), item.get("confidence"), item.get("source"))
        siemens = report.get("siemens") or {}
        for field, info in siemens.get("fields", {}).items():
            for item in info.get("observations", []):
                row("siemens_identity", field, item.get("value"), item.get("confidence"), item.get("source"))
        for candidate in siemens.get("advisories", []):
            row("siemens_advisory", candidate.get("advisory", {}).get("identifier"),
                candidate.get("disposition"), "potential", "")
        for decision in (report.get("assessment_state") or {}).get("operator_decisions", []):
            row("operator_decision", decision.get("capability"), decision.get("decision"), "", "")
        for key in ("findings", "advisory_candidates", "recommendations", "limitations"):
            for item in report.get(key, []):
                row(key, "", json.dumps(item, ensure_ascii=False), "", "")
        return "text/csv; charset=utf-8", stream.getvalue().encode()
    if format_name == "html":
        content = escape(json.dumps(report, indent=2, ensure_ascii=False))
        return "text/html; charset=utf-8", (
            '<!doctype html><html lang="en"><meta charset="utf-8"><title>OTS assessment report</title>'
            '<h1>OT Safe Assessment</h1><p>Evidence, observations and confidence</p><pre>'
            + content + "</pre></html>"
        ).encode()
    raise ValueError("Unsupported report format.")
