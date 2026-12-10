"""Offline OPC UA NodeSet2 Device Integration identity properties."""
from datetime import UTC, datetime
import json
import re
from pathlib import Path
import xml.etree.ElementTree as ET

from .contracts import Asset
from .siemens_identity import FieldObservation, IdentityField, Source, normalize_field
from .local_evidence import read_regular_file
from .target_models import Origin

MAX_XML_BYTES = 256 * 1024
MAX_XML_NODES = 4096
UA = "{http://opcfoundation.org/UA/2011/03/UANodeSet.xsd}"
TYPES = "{http://opcfoundation.org/UA/2008/02/Types.xsd}"
DI_URI = "http://opcfoundation.org/UA/DI/"
PROPERTIES = {
    "Manufacturer": IdentityField.MANUFACTURER,
    "Model": IdentityField.PRODUCT_MODEL,
    "HardwareRevision": IdentityField.HARDWARE_REVISION,
    "SoftwareRevision": IdentityField.SOFTWARE,
    "ProductCode": IdentityField.PRODUCT_CODE,
}


def _document(data: bytes) -> ET.Element:
    text = data.decode("utf-8-sig")
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", text, re.IGNORECASE) or "\x00" in text:
        raise ValueError("unsupported XML declaration")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as error:
        raise ValueError("malformed NodeSet XML") from error
    if root.tag != UA + "UANodeSet" or sum(1 for _ in root.iter()) > MAX_XML_NODES:
        raise ValueError("unsupported NodeSet schema or node count")
    return root


def load_diagnostic_export(manifest: Path, asset: Asset) -> tuple[FieldObservation, ...]:
    data = json.loads(read_regular_file(manifest, MAX_XML_BYTES))
    if (
        not isinstance(data, dict) or set(data) - {"schema_version", "target", "asset_id", "nodeset", "object_node", "observed_at", "origin"}
        or type(data.get("schema_version")) is not int or data["schema_version"] != 1
        or data.get("target") != str(asset.address) or data.get("asset_id") != asset.asset_id
    ):
        raise ValueError("invalid diagnostic manifest binding")
    origin = Origin(data.get("origin", Origin.IMPORTED))
    if origin is Origin.LIVE:
        raise ValueError("diagnostic export cannot claim live observation")
    filename = data["nodeset"]
    if not isinstance(filename, str) or Path(filename).name != filename or not filename.lower().endswith(".xml"):
        raise ValueError("NodeSet must be a local XML sibling")
    path = manifest.parent / filename
    return decode_nodeset(read_regular_file(path, MAX_XML_BYTES), object_node=data.get("object_node"),
                          stamp=data.get("observed_at"), origin=origin)


def decode_nodeset(data: bytes, *, object_node=None, stamp=None, origin=Origin.IMPORTED):
    root = _document(data)
    namespaces = [element.text for element in root.findall(f"{UA}NamespaceUris/{UA}Uri")]
    if namespaces.count(DI_URI) != 1:
        raise ValueError("missing or ambiguous Device Integration namespace")
    prefix = f"{namespaces.index(DI_URI) + 1}:"

    properties = []
    objects = {node.attrib["NodeId"] for node in root.findall(UA + "UAObject") if "NodeId" in node.attrib}
    variables = root.findall(UA + "UAVariable")
    for node in variables:
        name = node.attrib.get("BrowseName", "")
        if not name.startswith(prefix) or name[len(prefix):] not in PROPERTIES:
            continue
        parents = {
            reference.text.strip()
            for reference in node.findall(f"{UA}References/{UA}Reference")
            if reference.attrib.get("ReferenceType") in {"HasProperty", "i=46"}
            and reference.attrib.get("IsForward") == "false" and reference.text
        }
        if node.attrib.get("ParentNodeId"):
            parents.add(node.attrib["ParentNodeId"])
        if len(parents) > 1:
            raise ValueError("ambiguous diagnostic property parent")
        parent = next(iter(parents), None)
        if parent not in objects:
            continue
        value = node.find(UA + "Value")
        if value is None:
            continue
        text = value.findtext(TYPES + "String")
        if text is None:
            text = value.findtext(TYPES + "LocalizedText/" + TYPES + "Text")
        if text and text.strip():
            properties.append((parent, PROPERTIES[name[len(prefix):]], text.strip()))

    if object_node is None:
        candidates = {parent for parent, _, _ in properties}
        if len(candidates) != 1:
            raise ValueError("select one diagnostic object from the NodeSet")
        object_node = next(iter(candidates))
    if not isinstance(object_node, str) or object_node not in objects:
        raise ValueError("unknown diagnostic object")
    if stamp is not None:
        if not isinstance(stamp, str) or len(stamp) > 40:
            raise ValueError("invalid diagnostic timestamp")
        stamp = datetime.fromisoformat(stamp)
        if stamp.tzinfo is None:
            raise ValueError("diagnostic timestamp requires timezone")
        stamp = stamp.astimezone(UTC).isoformat()
    rows = tuple(
        FieldObservation(field, normalize_field(field, value), Source.OPC_UA_NODESET, origin,
                         stamp, "diagnostic/nodeset")
        for parent, field, value in properties if parent == object_node
    )
    if not rows:
        raise ValueError("no supported diagnostic properties")
    return rows
