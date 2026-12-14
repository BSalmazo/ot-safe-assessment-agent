"""Reconcile endpoint observations and select typed, offline evidence reviews."""
from .inventory_import import INDUSTRIAL_APPLICATIONS

# These are existing passive parsers and documentary review paths.
STRUCTURES = {
    "modbus_tcp_device_identification": ("modbus_tcp", "modbus_device_identification"),
    "opc_ua_tcp_hello_ack": ("opc_ua", "opc_ua_transport"),
    "mqtt311_connect_connack": ("mqtt", "mqtt_transport"),
    "tpkt_cotp_connection_confirm": ("tpkt_cotp", "iso_transport"),
    "http_request_response": ("http", "http_exchange"),
}
DECODERS = {
    "s7comm": "s7_decoder_review", "s7comm_plus": "s7_decoder_review",
    "modbus_tcp": "modbus_decoder_review", "opc_ua": "opc_ua_decoder_review",
    "mqtt": "mqtt_decoder_review",
}
RANK = {"port_hint": 0, "external_probe_claim": 1, "decoder_observation": 2, "recorded_exchange": 3}
APPLICATION_BASIS = {"port_table_hint": "port_hint", "service_probe_claim": "external_probe_claim",
                     "decoder_label": "decoder_observation"}
HINT_ALIASES = {"ethernet_ip": "ethernet_ip_cip"}


def analyze_services(observations, identification):
    identification = identification or {}
    inventory = identification.get("inventory") or {}
    operational = identification.get("operational") or {}
    scope_refs = {source["reference"] for source in inventory.get("sources", ())
                  if source.get("origin") != "simulated"}
    managed_nmap_refs = {source["reference"] for source in inventory.get("sources", ())
                         if source.get("adapter") == "managed_nmap"}
    services = {}

    def endpoint(transport, port):
        return services.setdefault((transport, port), {"states": set(), "applications": {}, "modules": {}})

    def application(entry, name, basis, references):
        current = entry["applications"].setdefault((name, basis), set())
        current.update(references)

    for row in inventory.get("endpoints", ()):
        references = scope_refs.intersection(row["references"])
        if not references:
            continue
        entry = endpoint(row["transport"], row["port"])
        state_basis = "nmap_connect" if references & managed_nmap_refs else row["basis"]
        entry["states"].add((row["state"], state_basis, row["side"]))
        basis = APPLICATION_BASIS.get(row["basis"])
        if basis and row["application"] not in {None, "s7", "iso-tsap"}:
            application(entry, row["application"], basis, references)
            if basis == "decoder_observation":
                module = DECODERS.get(row["application"], "decoder_provenance_review")
                entry["modules"].setdefault(module, set()).update(references)

    for row in observations:
        if row.origin == "live" and row.state != "not_observed":
            entry = endpoint("tcp", row.port)
            entry["states"].add((row.state, "active_tcp", "target_service"))
            if row.protocol_hint:
                application(entry, HINT_ALIASES.get(row.protocol_hint, row.protocol_hint), "port_hint", (f"tcp/{row.port}",))

    captures = list(operational.get("captures", ()))
    if identification.get("capture"):
        captures.append(identification["capture"])
    for capture in captures:
        if capture.get("origin") == "simulated":
            continue
        reference = capture.get("reference", "classic-pcap")
        for flow in capture.get("flows", ()):
            entry = endpoint(flow["transport"], flow["target_port"])
            entry["states"].add(("recorded_traffic", "packet_capture", flow["direction"]))
            if flow.get("observed_transport"):
                entry["states"].add((flow["observed_transport"], "packet_capture", "target_responder"))
            if flow.get("confidence") == "hypothesis" and flow.get("service"):
                name = flow["service"]
                application(entry, HINT_ALIASES.get(name, name), "port_hint", (reference,))
            for event in flow.get("structural_observations", ()):
                if event in STRUCTURES:
                    name, module = STRUCTURES[event]
                    entry["modules"].setdefault(module, set()).add(reference)
                    if name != "tpkt_cotp":
                        application(entry, name, "recorded_exchange", (reference,))

    result = []
    for (transport, port), entry in sorted(services.items()):
        candidates = sorted(entry["applications"].items(), key=lambda row: (-RANK[row[0][1]], row[0][0]))
        strongest = {name for (name, basis), _ in candidates if RANK[basis] == RANK[candidates[0][0][1]]}
        classes = {("industrial" if name in INDUSTRIAL_APPLICATIONS else "non_industrial")
                   for name in strongest if name != "iso_on_tcp_or_s7"}
        status = next(iter(classes)) if len(classes) == 1 else "mixed" if classes else "unidentified"
        if all(basis in {"active_tcp", "nmap_connect"} and state != "open" for state, basis, _ in entry["states"]):
            status = "not_established"
        result.append({"transport": transport, "port": port, "classification": status,
                       "states": [{"state": state, "basis": basis, "role": role}
                                  for state, basis, role in sorted(entry["states"])],
                       "candidates": [{"application": name, "basis": basis, "references": sorted(refs)}
                                      for (name, basis), refs in candidates],
                       "modules": [{"name": name, "references": sorted(refs)}
                                   for name, refs in sorted(entry["modules"].items())]})
    return result
