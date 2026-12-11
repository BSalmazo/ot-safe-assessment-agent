"""Recognize and associate selected local files without a hand-written manifest."""
from hashlib import sha256
import csv
import json
from io import StringIO
from pathlib import Path
import re

from .capture_analysis import MAGIC, MAX_CAPTURE_BYTES
from .capture_import import TSHARK, PREFIX_PACKETS, offline_capture_fields
from .diagnostic_export import MAX_XML_BYTES
from .inventory_import import MAX_BYTES
from .local_evidence import read_regular_file
from .operational_evidence import CHANNELS, asset_column, project_operational

MAX_SELECTION = 12
MAX_MANAGED_SELECTION = 32
MAX_SELECTED_BYTES = 32 * 1024 * 1024
MAX_CVE_BYTES = 512 * 1024
MAX_MANAGED_ENDPOINTS = 1024


class IntakeError(ValueError):
    """A safe per-selection diagnostic without private filenames or data."""


def _json_format(text):
    try:
        body = json.loads(text)
    except json.JSONDecodeError:
        first_lines = (line for line in text.splitlines() if line.strip())
        body = json.loads(next(first_lines, "null"))
    if isinstance(body, list) and body and isinstance(body[0], dict) and "_source" in body[0]:
        return "tshark"
    if isinstance(body, dict):
        if body.get("dataType") == "CVE_RECORD":
            return "cve"
        if {"schema_version", "target", "records"} <= body.keys():
            return "industrial-json"
        if {"id.orig_h", "id.resp_h", "proto", "ts"} <= body.keys():
            return "zeek"
        if isinstance(body.get("event_type"), str):
            return "suricata"
        if isinstance(body.get("layers"), dict) or set(body) == {"index"}:
            return "tshark"
    raise ValueError("Unsupported JSON evidence format.")


def identify(raw):
    if raw[:4] in MAGIC:
        return "pcap"
    if raw.startswith(b"\x0a\x0d\x0d\x0a"):
        return "pcapng"
    if len(raw) > MAX_BYTES:
        raise ValueError("This exported evidence exceeds the file limit.")
    text = raw.decode("utf-8-sig").lstrip()
    if text.startswith("#separator "):
        return "zeek"
    if text.startswith("<"):
        if re.search(r"<nmaprun(?:\s|>)", text[:4096]):
            return "nmap"
        if len(raw) <= MAX_XML_BYTES and re.search(r"<(?:[\w.-]+:)?UANodeSet(?:\s|>)", text[:4096]):
            return "nodeset2"
    if text.startswith(("{", "[")):
        return _json_format(text)
    if "," in text.partition("\n")[0]:
        if "ip_address" in map(asset_column, next(csv.reader(StringIO(text)), ())):
            return "asset-csv"
    raise ValueError("Unsupported evidence format.")


def read_selected(paths: tuple[Path, ...], target, *, simulated=False, cancelled=lambda: False, managed=False,
                  acquired=b"", diagnostic=None, activity=None):
    if not 1 <= len(paths) + bool(acquired) <= (MAX_MANAGED_SELECTION if managed else MAX_SELECTION):
        raise IntakeError("Select between one and twelve evidence files.")
    items, cves = [], []
    seen = set()
    rejected = 0
    remaining = MAX_SELECTED_BYTES - len(acquired)
    if acquired:
        digest = sha256(acquired).hexdigest()
        items.append(({"format": "pcap", "origin": "imported", "acquisition": "managed-interface",
                       "channel": "traffic_capture", "automatic": True, "sha256": digest,
                       "association": "address_matched", "adapter": "managed_passive_interface"}, acquired))
        seen.add(digest)
    for index, path in enumerate(paths, 1):
        if cancelled():
            raise IntakeError("Evidence processing cancelled.")
        try:
            raw = read_regular_file(path.expanduser(), remaining if managed else MAX_SELECTED_BYTES)
            if managed:
                remaining -= len(raw)
            fmt = identify(raw)
            if path == diagnostic and fmt not in {"nodeset2", "industrial-json", "asset-csv"}:
                raise ValueError("The registered diagnostic uses an unsupported format.")
            digest = sha256(raw).hexdigest()
            if fmt == "cve":
                if len(raw) > MAX_CVE_BYTES:
                    raise ValueError("CVE record exceeds the file limit.")
                if digest not in seen:
                    cves.append(raw)
                seen.add(digest)
                continue
            channel = "traffic_capture" if fmt == "pcapng" else CHANNELS.get(fmt, "device_diagnostic")
            # File ancestry is unknown. All traffic views share one conservative acquisition.
            acquisition = "selected-traffic" if channel == "traffic_capture" else f"selected-{index}"
            row = {
                "format": fmt, "origin": "simulated" if simulated else "imported", "acquisition": acquisition,
                "channel": channel, "automatic": True, "sha256": digest,
                "association": "operator_bound" if fmt == "nodeset2" else "address_matched",
            }
            if path == diagnostic:
                row["adapter"] = "registered_engineering_export"
            large_capture = fmt in {"pcap", "pcapng"} and len(raw) > MAX_CAPTURE_BYTES
            if (fmt == "pcapng" or large_capture) and digest not in seen:
                operation = f"tshark-{index}"
                description = f"Decode capture {index} offline"
                if activity and TSHARK.is_file():
                    activity.record(operation, "TShark", description, "running")
                try:
                    raw = offline_capture_fields(raw, target, prefix=large_capture, cancelled=cancelled)
                except (ValueError, OSError):
                    if activity:
                        activity.record(operation, "TShark", description, "failed" if TSHARK.is_file() else "unavailable",
                                        "Offline conversion failed." if TSHARK.is_file() else "System TShark is missing.")
                    raise
                if activity:
                    activity.record(operation, "TShark", description, "completed", "Scoped packet rows decoded.",
                                    len(json.loads(raw)))
                row["converted_format"] = "tshark"
                if large_capture:
                    row["capture_prefix_limit"] = PREFIX_PACKETS
            elif fmt == "industrial-json":
                document = json.loads(raw)
                if document.get("records") and all(isinstance(item, dict) and item.get("source") == "simulated"
                                                   for item in document["records"]):
                    row["origin"] = "simulated"
            items.append((row, b"" if digest in seen else raw))
            seen.add(digest)
        except (OSError, ValueError, UnicodeError, csv.Error, RecursionError) as error:
            if managed:
                rejected += 1
                continue
            message = str(error) if isinstance(error, ValueError) and not isinstance(error, (UnicodeError, json.JSONDecodeError)) else (
                "The selected file is unreadable or has invalid structured text."
            )
            raise IntakeError(f"Evidence file {index}. {message}") from error
    if not items:
        raise IntakeError("Select at least one target evidence file alongside advisory records.")
    if not managed:
        return project_operational(items, target, advisory_inputs=tuple(cves), cancelled=cancelled)
    try:
        result = project_operational(items, target, advisory_inputs=tuple(cves), cancelled=cancelled,
                                     max_endpoints=MAX_MANAGED_ENDPOINTS)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        # Isolate a failing source without dropping the rest of the approved feed.
        eligible = []
        for item in items:
            if cancelled():
                raise IntakeError("Evidence processing cancelled.")
            if not item[1]:
                continue
            try:
                project_operational((item,), target, cancelled=cancelled, max_endpoints=MAX_MANAGED_ENDPOINTS)
            except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
                rejected += 1
            else:
                eligible.append(item)
        result = project_operational(eligible, target, advisory_inputs=tuple(cves), cancelled=cancelled,
                                     max_endpoints=MAX_MANAGED_ENDPOINTS)
    result.data["rejected_files"] = rejected
    return result
