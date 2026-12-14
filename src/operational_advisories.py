"""Conservative offline matching against published CVE Record Format 5 records."""
from hashlib import sha256
import json
import re

from .industrial import Field, _version
from .research_connectors import CVE, clean_text

_VERSION_RULE = re.compile(r"(?:All versions )?(<=|<|>=|>)?\s*([vV]?[0-9]{1,6}(?:\.[0-9]{1,6}){0,3})")
_STATUSES = {"affected", "unaffected", "unknown"}


def _key(value):
    return " ".join(value.casefold().split()) if isinstance(value, str) else ""


# Exact public product names mapped to a reviewed CVE Services record.
# Source: https://www.cve.org/CVERecord?id=CVE-2022-38465
_PUBLIC_PRODUCTS = {
    ("siemens", "simatic s7-1200 cpu family (incl. siplus variants)"): "CVE-2022-38465",
    ("siemens", "simatic s7-1200"): "CVE-2022-38465",
}


def public_product_advisory(identity):
    """Select one public record from recent target-bound documentary identity."""
    maker = identity.get(Field.MANUFACTURER) or {}
    fields = [identity.get(field) or {} for field in (Field.PRODUCT_FAMILY, Field.HARDWARE)]

    def established(item):
        return item.get("value") and item.get("status") != "conflicting" and any(
            row.get("freshness") == "recent" and row.get("origin") == "imported"
            and row.get("association", "address_matched") == "address_matched"
            and row.get("channel") in {"device_diagnostic", "asset_inventory"}
            for row in item.get("observations", ())
        )

    if not established(maker) or any(row.get("status") == "conflicting" for row in fields):
        return None
    ids = {_PUBLIC_PRODUCTS.get((_key(maker["value"]), _key(row.get("value"))))
           for row in fields if established(row)}
    ids.discard(None)
    if len(ids) == 1:
        return ids.pop()
    return None


def _product_key(vendor, value):
    name = _key(value)
    if _key(vendor) == "siemens" and name == "simatic s7-1200":
        return "simatic s7-1200 cpu family (incl. siplus variants)"
    return name


def _version_status(entry, version):
    if (not isinstance(entry, dict) or entry.get("status") not in _STATUSES
            or not isinstance(entry.get("version"), str) or entry.get("changes")):
        return None
    status = entry["status"]
    raw = entry["version"]
    if raw in {"All versions", "*"} and not ({"lessThan", "lessThanOrEqual"} & entry.keys()):
        return status
    bounds = {"lessThan", "lessThanOrEqual"} & entry.keys()
    if bounds:
        if len(bounds) != 1 or entry.get("versionType") not in {"custom", "semver"}:
            return None
        bound = bounds.pop()
        upper = _version(entry[bound])
        lower = _version(raw) if raw not in {"*", "0"} else (0, 0, 0, 0)
        if lower > upper or (lower == upper and bound == "lessThan"):
            return None
        return status if lower <= version and (version < upper or bound == "lessThanOrEqual" and version == upper) else ""
    match = _VERSION_RULE.fullmatch(raw)
    if not match:
        return None
    bound = _version(match[2])
    op = match[1]
    matches = {None: version == bound, "<": version < bound, "<=": version <= bound,
               ">": version > bound, ">=": version >= bound}
    if not matches[op]:
        return "unaffected" if raw.startswith("All versions ") and status == "affected" else ""
    return status


def _affected_status(entries, firmware, default):
    try:
        version = _version(firmware)
        results = {_version_status(entry, version) for entry in entries}
    except (ValueError, TypeError):
        return "unknown"
    if None in results or "unknown" in results:
        return "unknown"
    matched = results - {""}
    if len(matched) == 1:
        return matched.pop()
    return default if not matched and default in _STATUSES else "unknown"


def correlate_cve_records(inputs, identity):
    results = []
    identifiers = set()
    vendor = identity[Field.MANUFACTURER]["value"]
    model = identity[Field.HARDWARE]["value"]
    family = identity[Field.PRODUCT_FAMILY]["value"]
    product_keys = {_product_key(vendor, model), _product_key(vendor, family)}
    firmware = identity[Field.FIRMWARE]
    for raw in inputs:
        data = json.loads(raw)
        meta = data.get("cveMetadata", {})
        identifier = meta.get("cveId", "")
        if (data.get("dataType") != "CVE_RECORD" or data.get("dataVersion") not in {"5.0", "5.1", "5.2"}
                or meta.get("state") != "PUBLISHED" or not CVE.fullmatch(identifier) or identifier in identifiers):
            raise ValueError("Expected distinct published CVE Record Format 5 documents.")
        identifiers.add(identifier)
        cna = data["containers"]["cna"]
        affected = cna.get("affected", [])
        if not isinstance(affected, list) or len(affected) > 256:
            raise ValueError("Too many CVE product entries.")
        products = [item for item in affected if _key(item.get("vendor")) == _key(vendor)
                    and _key(item.get("vendor")) not in {"", "n/a", "unknown"}
                    and _product_key(vendor, item.get("product")) in product_keys and _key(item.get("product"))]
        target_identity = [Field.MANUFACTURER]
        for field, value in ((Field.HARDWARE, model), (Field.PRODUCT_FAMILY, family)):
            if value and any(_product_key(vendor, item["product"]) == _product_key(vendor, value)
                             for item in products):
                target_identity.append(field)
        if not products:
            disposition = "insufficient_evidence" if not vendor or not (model or family) else "unmatched_product"
        elif not firmware["value"] or not any(row["freshness"] == "recent" for row in firmware["observations"]):
            disposition = "insufficient_evidence"
        else:
            statuses = set()
            for item in products:
                entries = item.get("versions", [])
                if not isinstance(entries, list) or len(entries) > 128:
                    raise ValueError("Too many CVE version entries.")
                if any(item.get(key) for key in ("platforms", "modules", "programFiles", "programRoutines")):
                    statuses.add("unknown")
                else:
                    statuses.add(_affected_status(entries, firmware["value"], item.get("defaultStatus")))
            recent = all(any(row["freshness"] == "recent" for row in identity[field]["observations"])
                         for field in target_identity)
            disposition = "insufficient_evidence"
            if recent and statuses == {"affected"}:
                disposition = "potentially_applicable"
            elif recent and statuses == {"unaffected"}:
                disposition = "excluded_version"
        remediations = cna.get("solutions", [])
        solution = next((clean_text(row.get("value"), 320) for row in remediations[:12]
                         if row.get("lang") == "en" and clean_text(row.get("value"), 320)), "")
        results.append({
            "identifier": identifier, "disposition": disposition, "sha256": sha256(raw).hexdigest(),
            "relevance": ("exact_recorded_product" if products else
                          "undetermined" if disposition == "insufficient_evidence" else "no_exact_recorded_product"),
            "official_reference": f"https://www.cve.org/CVERecord?id={identifier}",
            "published": clean_text(meta.get("datePublished"), 40),
            "products": [clean_text(item.get("product"), 180) for item in products[:12]],
            "remediation": solution or "Review the official record and use a vendor-supported remediation plan.",
            "identity_fields": [field for field in (Field.MANUFACTURER, Field.HARDWARE, Field.PRODUCT_FAMILY,
                                                     Field.REVISION, Field.FIRMWARE)],
            "matching_fields": [*target_identity, Field.FIRMWARE] if products else [],
        })
    return results
