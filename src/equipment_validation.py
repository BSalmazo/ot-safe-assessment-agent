"""Compare assessment evidence with a separately supplied engineering reference."""
from hashlib import sha256
from pathlib import Path
import csv
import json

from .evidence_intake import identify
from .industrial import Field, Source, _version, decode_evidence, summarize
from .local_evidence import read_regular_file
from .operational_evidence import _asset_csv

FIELDS = (
    Field.MANUFACTURER, Field.PRODUCT_FAMILY, Field.CPU_MODEL, Field.ORDER_NUMBER, Field.REVISION,
    Field.FIRMWARE, Field.PROTOCOL, Field.SECURITY, Field.ENCRYPTION,
)


def _value(field, value):
    if field is Field.FIRMWARE:
        try:
            return _version(value)
        except ValueError:
            pass
    return " ".join(value.casefold().split())


def compare_engineering_reference(path: Path, target, assessment):
    raw = read_regular_file(path.expanduser(), 512 * 1024)
    digest = sha256(raw).hexdigest()
    if any(source["sha256"] == digest for source in assessment.data["sources"]):
        raise ValueError("The engineering reference must be separate from the evaluated evidence.")
    fmt = identify(raw)
    if fmt == "asset-csv":
        try:
            rows = _asset_csv(raw, target, {"origin": "imported", "reference": "engineering-reference", "acquired_at": None})
        except csv.Error as error:
            raise ValueError("Malformed engineering reference CSV.") from error
    elif fmt == "industrial-json":
        rows = decode_evidence(json.loads(raw), str(target))
    else:
        raise ValueError("Supply a separately obtained target-bound engineering CSV or normalized diagnostic JSON.")
    if any(row.source is Source.SIMULATED for row in rows):
        raise ValueError("Simulated evidence cannot act as the engineering reference.")
    expected = summarize(rows)
    counts = dict.fromkeys(("correct", "incorrect", "missing", "conflicting", "reference_missing"), 0)
    comparisons = []
    for field in FIELDS:
        reference, evaluated = expected[field], assessment.identity[field]
        wanted, actual = reference["value"], evaluated["value"]
        evidence = sorted({row["reference"] for row in evaluated["observations"]})
        if field is Field.PROTOCOL and actual is None and evaluated["status"] != "conflicting":
            candidates = assessment.data["protocols"]
            matching = next((row for row in candidates if row["application"] == wanted), None)
            if matching:
                actual, evidence = matching["application"], matching["references"]
        if wanted is None:
            result = "reference_missing"
        elif evaluated["status"] == "conflicting":
            result = "conflicting"
        elif actual is None:
            result = "missing"
        else:
            result = "correct" if _value(field, actual) == _value(field, wanted) else "incorrect"
        counts[result] += 1
        comparisons.append({"field": field, "reference_value": wanted, "assessment_value": actual,
                            "result": result, "evidence": evidence})
    return {"status": "operator_reference_comparison", "source_format": fmt, "reference_sha256": digest,
            "counts": counts, "fields": comparisons, "physical_interoperability": "unverified"}
