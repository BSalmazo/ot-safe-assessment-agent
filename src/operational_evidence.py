"""Local, exact-target operational acquisitions and corroboration."""
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from ipaddress import ip_address
import csv
import json
from io import StringIO
from pathlib import Path
import re

from .capture_analysis import MAX_CAPTURE_BYTES, decode_capture
from .diagnostic_export import MAX_XML_BYTES, decode_nodeset
from .industrial import Evidence, Field, Source, decode_evidence, fields, from_diagnostics, summarize
from .inventory_import import FORMATS, MAX_BYTES, MAX_ENDPOINTS, project_inventory
from .local_evidence import read_regular_file
from .target_models import Origin

FRESH_FOR = timedelta(days=30)
CLOCK_SKEW = timedelta(minutes=5)
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}")
DIGEST = re.compile(r"[a-f0-9]{64}")
CHANNELS = {
    "nmap": "network_inventory", "tshark": "traffic_capture", "zeek": "traffic_capture",
    "suricata": "traffic_capture", "pcap": "traffic_capture", "nodeset2": "device_diagnostic",
    "asset-csv": "asset_inventory",
}
KINDS = {*CHANNELS.values(), "configuration_export"}


@dataclass(frozen=True)
class OperationalEvidence:
    inventory: dict | None
    data: dict
    identity: dict
    origins: frozenset[Origin]
    advisory_inputs: tuple[bytes, ...]


def _instant(value):
    if not isinstance(value, str) or len(value) > 40:
        raise ValueError("An ISO 8601 acquisition timestamp is required.")
    date = datetime.fromisoformat(value)
    if date.utcoffset() is None:
        raise ValueError("An acquisition timestamp must include a timezone.")
    return date.astimezone(UTC)


def _member(folder, name, size):
    if not isinstance(name, str) or name in {"", ".", ".."} or Path(name).name != name or len(name) > 160:
        raise ValueError("Evidence files must be siblings of the manifest.")
    return read_regular_file(folder / name, size)


def _declared_identity(records, receipt):
    return tuple(replace(record, reference=receipt["reference"]) for record in records)



def asset_column(name):
    key = re.sub(r"[ -]+", "_", name.strip().casefold())
    aliases = {"ip": "ip_address", "ipv4_address": "ip_address", "ipv6_address": "ip_address",
               "device_model": "hardware_model", "firmware_version": "firmware", "order_code": "order_number"}
    column = aliases.get(key, key)
    return column if column in {"ip_address", "observed_at", *Field} else None

def _asset_csv(raw, target, receipt):
    reader = csv.DictReader(StringIO(raw.decode("utf-8-sig"), newline=""), strict=True)
    names = reader.fieldnames or ()
    columns = {name: asset_column(name) for name in names}
    supported = [key for key in columns.values() if key is not None]
    if len(set(names)) != len(names) or len(set(supported)) != len(supported) or "ip_address" not in supported:
        raise ValueError("Expected asset CSV with an unambiguous IP address and supported identity columns.")
    matched = []
    for index, row in enumerate(reader):
        if index >= 4000 or None in row or None in row.values():
            raise ValueError("Invalid asset inventory row or row count.")
        row = {key: row[name] for name, key in columns.items() if key is not None}
        if "%" not in row["ip_address"] and ip_address(row["ip_address"]) == target:
            values = {key: value.strip() for key, value in row.items() if key not in {"ip_address", "observed_at"} and value.strip()}
            stamp = row.get("observed_at", "").strip()
            matched.append((fields(values), _instant(stamp).isoformat() if stamp else receipt["acquired_at"]))
    if len(matched) != 1:
        raise ValueError("Asset CSV must contain exactly one populated row for this target.")
    origin = Source.SIMULATED if receipt["origin"] == "simulated" else Source.IMPORTED
    values, stamp = matched[0]
    return (Evidence(values, origin, receipt["reference"], stamp),)


def _identity_quality(records, receipts, now):
    identity = summarize(records)
    for info in identity.values():
        for item in info["observations"]:
            item.update(receipts[item["reference"]])
            if not item["observed_at"]:
                item["freshness"] = "undated"
            elif now - _instant(item["observed_at"]) > FRESH_FOR:
                item["freshness"] = "stale"
            else:
                item["freshness"] = "recent"
        fresh = [item for item in info["observations"] if item["freshness"] == "recent"]
        groups = {item["acquisition"] for item in fresh}
        channels = {item["channel"] for item in fresh}
        if info["value"] is not None:
            if len(groups) > 1 and len(channels) > 1 and all(not item.get("automatic") for item in fresh):
                result = "independently_corroborated"
            elif not fresh:
                result = "stale" if any(item["freshness"] == "stale" for item in info["observations"]) else "undated"
            elif len({item["acquisition"] for item in info["observations"]}) > 1:
                result = "agreement"
            elif len(info["observations"]) > 1:
                result = "same_acquisition"
            else:
                result = "single_source"
        else:
            result = info["status"]
        info["quality"] = result
    return identity


def load_operational(path: Path, target, *, now: datetime | None = None) -> OperationalEvidence:
    document = json.loads(read_regular_file(path, 64 * 1024))
    if (not isinstance(document, dict) or set(document) - {"schema_version", "target", "sources", "cve_records"}
            or type(document.get("schema_version")) is not int or document["schema_version"] != 1
            or not isinstance(document.get("target"), str) or "%" in document["target"]
            or ip_address(document["target"]) != target
            or not isinstance(document.get("sources"), list) or not 1 <= len(document["sources"]) <= 12):
        raise ValueError("Invalid target-bound operational manifest.")
    now = now or datetime.now(UTC)
    acquisitions = {}
    required = {"acquisition", "channel", "format", "origin", "acquired_at", "path", "sha256"}
    prepared = []
    for row in document["sources"]:
        if (not isinstance(row, dict) or not required <= row.keys() or row.keys() - required - {"object_node"}
                or any(not isinstance(row[key], str) for key in required)):
            raise ValueError("Invalid acquisition source.")
        fmt, origin, acquisition, channel = (row[key] for key in ("format", "origin", "acquisition", "channel"))
        if (not IDENTIFIER.fullmatch(acquisition) or not DIGEST.fullmatch(row["sha256"])
                or origin not in {"operational", "simulated"} or channel not in KINDS
                or ("object_node" in row and fmt != "nodeset2")
                or (fmt != "industrial-json" and CHANNELS.get(fmt) != channel)
                or (fmt == "industrial-json" and channel not in {"device_diagnostic", "asset_inventory", "configuration_export"})):
            raise ValueError("Invalid acquisition format, origin or channel.")
        stamp = _instant(row["acquired_at"])
        if stamp > now + CLOCK_SKEW:
            raise ValueError("Acquisition time is in the future.")
        descriptor = (origin, channel, stamp)
        if acquisitions.setdefault(acquisition, descriptor) != descriptor:
            raise ValueError("Files from one acquisition must agree on origin, channel and time.")
        size = MAX_CAPTURE_BYTES if fmt == "pcap" else MAX_XML_BYTES if fmt == "nodeset2" else MAX_BYTES
        raw = _member(path.parent, row["path"], size)
        digest = sha256(raw).hexdigest()
        if digest != row["sha256"]:
            raise ValueError("Evidence digest mismatch.")
        prepared.append((row, raw))
    official_records = document.get("cve_records", [])
    if not isinstance(official_records, list) or len(official_records) > 12:
        raise ValueError("Too many local CVE records.")
    advisory_inputs = tuple(_member(path.parent, name, 512 * 1024) for name in official_records)
    return project_operational(prepared, target, advisory_inputs=advisory_inputs, now=now)


def project_operational(prepared, target, *, advisory_inputs=(), now=None, cancelled=lambda: False,
                        max_endpoints=MAX_ENDPOINTS):
    """Project validated manifest entries or automatically recognized local inputs."""
    now = now or datetime.now(UTC)
    results, captures, inventory_files, receipts = [], [], [], {}
    hashes = set()
    sim_identity, ops_identity = [], []
    duplicates = 0
    for index, (row, raw) in enumerate(prepared, 1):
        if cancelled():
            raise ValueError("Evidence processing cancelled.")
        fmt, origin, acquisition, channel = (row[key] for key in ("format", "origin", "acquisition", "channel"))
        automatic = row.get("automatic", False)
        stamp = _instant(row["acquired_at"]) if row.get("acquired_at") else None
        digest = row["sha256"]
        if digest in hashes:
            if not automatic:
                raise ValueError("Evidence digest mismatch or duplicate acquisition.")
            duplicates += 1
            continue
        hashes.add(digest)
        reference = f"acquisition/{index}"
        receipt = {"reference": reference, "acquisition": acquisition, "channel": channel, "origin": origin,
                   "format": fmt, "sha256": digest, "acquired_at": stamp.isoformat() if stamp else None,
                   "freshness": _freshness(stamp, now)}
        if automatic:
            receipt.update(automatic=True, association=row["association"])
        if row.get("adapter"):
            receipt["adapter"] = row["adapter"]
        if row.get("converted_format"):
            receipt["converted_format"] = row["converted_format"]
        if row.get("capture_prefix_limit"):
            receipt["capture_prefix_limit"] = row["capture_prefix_limit"]
        group = sim_identity if origin == "simulated" else ops_identity
        decoder_format = row.get("converted_format", fmt)
        if decoder_format in FORMATS:
            inventory_files.append((decoder_format, "simulated" if group is sim_identity else "imported", raw,
                                    {"asset_source": reference, "acquisition": acquisition, "input_sha256": digest}))
        elif fmt == "pcap":
            observations = {}

            def record_modbus(timestamp, port, objects):
                observed = {field: value.strip() for field, (_, value) in zip(
                    (Field.MANUFACTURER, Field.PRODUCT_CODE, Field.DEVICE_REVISION), objects, strict=True
                ) if value.strip()}
                observed[Field.PROTOCOL] = "modbus_tcp"
                key = tuple(observed.items())
                if key in observations or len(observations) < 32:
                    previous = observations.get(key)
                    if previous is None or timestamp > previous.observed_at:
                        observations[key] = Evidence(observed, Source.SIMULATED if group is sim_identity else Source.IMPORTED,
                                                     reference, timestamp)

            capture = decode_capture(raw, target, synthetic=group is sim_identity, modbus_identity=record_modbus)
            if not capture.scoped_packets:
                raise ValueError("Capture did not contain the authorized target.")
            captures.append({"reference": reference, **asdict(capture)})
            if observations:
                receipt["identity_basis"] = "matched_modbus_basic_device_identification"
                group.extend(observations.values())
            if capture.flows:
                receipt["first_observed"] = min(flow.first_seen for flow in capture.flows)
                receipt["last_observed"] = max(flow.last_seen for flow in capture.flows)
                _apply_observed_time(receipt, now)
        elif fmt == "nodeset2":
            items = decode_nodeset(raw, object_node=row.get("object_node"), stamp=receipt["acquired_at"],
                                   origin=Origin.SIMULATED if group is sim_identity else Origin.IMPORTED)
            group.extend(_declared_identity(from_diagnostics(items), receipt))
        else:
            try:
                items = (_asset_csv(raw, target, receipt) if fmt == "asset-csv"
                         else decode_evidence(json.loads(raw), str(target)))
            except csv.Error as error:
                raise ValueError("Malformed asset inventory CSV.") from error
            for item in items:
                if ((item.source is Source.SIMULATED) != (group is sim_identity)
                        or (stamp is not None and item.observed_at and _instant(item.observed_at) > stamp + CLOCK_SKEW)):
                    raise ValueError("Evidence origin or time conflicts with its acquisition.")
            if automatic:
                times = [_instant(item.observed_at) for item in items if item.observed_at]
                if times:
                    receipt["first_observed"], receipt["last_observed"] = min(times).isoformat(), max(times).isoformat()
                    _apply_observed_time(receipt, now)
            group.extend(_declared_identity(items, receipt))
        results.append(receipt)
        receipts[reference] = receipt

    inventory = project_inventory(inventory_files, target, allow_unmatched=bool(captures or ops_identity or sim_identity)
                                  and any(item["automatic"] for item in results if "automatic" in item),
                                  max_endpoints=max_endpoints) if inventory_files else None
    reports = {item["asset_source"]: item for item in (inventory or {}).get("sources", ())}
    for ref, item in reports.items():
        receipt = receipts[ref]
        receipt["matched_target"] = item["matched_target"]
        receipt["first_observed"], receipt["last_observed"] = item["first_observed"], item["last_observed"]
        _apply_observed_time(receipt, now)
    # Repeated dissection of one capture contributes one acquisition to any protocol label.
    protocol_observations, simulated_protocols = [], []
    for label in (inventory or {}).get("protocols", ()):
        refs = {item["asset_source"] for item in reports.values() if item["reference"] in label["references"]}
        historical = {ref for ref in refs if receipts[ref]["origin"] != "simulated"}
        simulated = refs - historical
        current = {receipts[ref]["acquisition"] for ref in historical if receipts[ref]["freshness"] == "recent"}
        if historical:
            protocol_observations.append({**label, "formats": sorted({receipts[ref]["format"] for ref in historical}),
                                          "references": sorted(historical), "recent_operational_acquisitions": len(current)})
        if simulated:
            simulated_protocols.append({"application": label["application"], "references": sorted(simulated)})
    envelopes = {}
    refs_by_number = {item["reference"]: item["asset_source"] for item in reports.values()}
    for row in (inventory or {}).get("endpoints", ()):
        if row["basis"] == "transport_envelope":
            for ref, count in row["references"].items():
                receipt = receipts[refs_by_number[ref]]
                if receipt["origin"] != "simulated":
                    # Counts are per file. A frame can appear in another representation.
                    entries = envelopes.setdefault(row["application"], {})
                    entries[receipt["reference"]] = entries.get(receipt["reference"], 0) + count
    identity = _identity_quality(ops_identity, receipts, now)
    matched_origins = frozenset(Origin.SIMULATED if row["origin"] == "simulated" else Origin.IMPORTED
                                for row in results if row.get("matched_target", True))
    return OperationalEvidence(inventory, {"sources": results, "duplicate_files_skipped": duplicates, "protocols": protocol_observations, "envelopes": envelopes,
                                           "captures": captures, "simulated_protocols": simulated_protocols,
                                           "simulated_identity": summarize(sim_identity)},
                               identity, matched_origins, advisory_inputs)


def _freshness(stamp, now):
    if stamp is None:
        return "undated"
    if stamp > now + CLOCK_SKEW:
        raise ValueError("Evidence time is in the future.")
    return "stale" if now - stamp > FRESH_FOR else "recent"


def _apply_observed_time(receipt, now):
    if not receipt["last_observed"]:
        return
    last = _instant(receipt["last_observed"])
    acquired = receipt["acquired_at"]
    if acquired and last > _instant(acquired) + CLOCK_SKEW:
        raise ValueError("A captured observation follows the declared acquisition time.")
    receipt["freshness"] = _freshness(last, now)
    if not acquired:
        receipt["acquired_at"] = last.isoformat()
