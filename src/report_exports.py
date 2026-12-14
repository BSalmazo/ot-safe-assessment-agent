"""Shared exports from sanitized assessments."""
import csv
from html import escape
from io import StringIO
import json

from .report_view import evidence_sections, report_sections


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
        industrial = report.get("industrial") or {}
        for field, info in (industrial.get("fields") or {}).items():
            for item in info.get("observations", []):
                row("industrial_evidence", field, item.get("value"), item.get("confidence"), item.get("source"))
        for candidate in industrial.get("advisory_candidates", []):
            row("industrial_advisory", candidate.get("identifier"), candidate.get("applicability"),
                "unverified", candidate.get("source"))
        operational = (report.get("identification") or {}).get("operational") or {}
        for source in operational.get("sources", ()):
            row("acquisition", source["reference"], source["sha256"], source["freshness"],
                " · ".join((source["format"], source["origin"], source["acquisition"], source["acquired_at"])))
        comparison = operational.get("equipment_validation") or {}
        for item in comparison.get("fields", ()):
            row("engineering_comparison", item["field"], item["assessment_value"], item["result"],
                comparison["reference_sha256"])
        for candidate in operational.get("cve_records", ()):
            row("official_cve", candidate["identifier"], candidate["disposition"], "unverified",
                candidate["official_reference"])
        inventory = (report.get("identification") or {}).get("inventory") or {}
        for source in inventory.get("sources", ()):
            row("inventory_source", source["reference"], source["sha256"],
                "target_matched" if source["matched_target"] else "no_target_match",
                f"{source['format']} · {source.get('origin', 'imported')}")
        for item in inventory.get("endpoints", ()):
            row("inventory_endpoint", f"{item['port']}/{item['transport']} {item['side']}",
                item["application"] or item["state"], item["basis"], ", ".join(item["references"]))
        for decision in (report.get("assessment_state") or {}).get("operator_decisions", []):
            row("operator_decision", decision.get("capability"), decision.get("decision"), "", "")
        for key in ("findings", "advisory_candidates", "recommendations", "limitations"):
            for item in report.get(key, []):
                row(key, "", json.dumps(item, ensure_ascii=False), "", "")
        return "text/csv; charset=utf-8", stream.getvalue().encode()
    if format_name == "html":
        sections = []
        for section in (*report_sections(report), *evidence_sections(report)):
            body = "".join(f"<p>{escape(paragraph)}</p>" for paragraph in section.paragraphs)
            if section.rows:
                headings = "".join(f"<th scope='col'>{escape(column)}</th>" for column in section.columns)
                rows = "".join("<tr>" + "".join(f"<td>{escape(cell)}</td>" for cell in row) + "</tr>"
                               for row in section.rows)
                body += f"<table><thead><tr>{headings}</tr></thead><tbody>{rows}</tbody></table>"
            sections.append(f"<section><h2>{escape(section.title)}</h2>{body}</section>")
        return "text/html; charset=utf-8", (
            '<!doctype html><html lang="en"><meta charset="utf-8"><title>OT Safe assessment report</title>'
            '<style>body{font:1rem system-ui;max-width:76rem;margin:2rem auto;padding:0 1rem;color:#182831}'
            'table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:.45rem;'
            'border-bottom:1px solid #b1bdc4;vertical-align:top}h2{border-top:1px solid #b1bdc4;padding-top:.7rem}'
            '</style><h1>OT Safe assessment report</h1>' + "".join(sections) + "</html>"
        ).encode()
    raise ValueError("Unsupported report format.")
