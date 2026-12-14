# Imported inventory and protocol evidence

Choose **New assessment**, enter one literal IP, expand **Advanced options and saved scopes**, enable **Analyze local evidence offline**, and enter one `FORMAT=PATH` per line under **Inventory sources**. Review the scope and start. The **Network**, **Device intelligence**, **Copilot**, and **Reports** pages use the same assessment. Run the equivalent CLI operation from the root of the source tree:

```bash
fixtures=data/inventory_fixtures
otsafe 127.0.0.1 --offline \
  --inventory "synthetic:nmap=$fixtures/nmap.xml" \
  --inventory "synthetic:tshark=$fixtures/tshark.json" \
  --inventory "synthetic:zeek=$fixtures/zeek.json" \
  --inventory "synthetic:suricata=$fixtures/suricata.json"
otsafe sessions list
otsafe reports
```

Use `fixtures=examples/data/inventory_fixtures` in the extracted offline bundle. Omit the `synthetic:` prefix for your own operational exports. Add `--industrial-evidence FILE` for target-bound inventory and diagnostics. Several industrial records can disagree without erasing any of the original claims. A bound OPC UA DI NodeSet2 manifest in the explicit assessment path projects manufacturer, model, hardware revision, software revision and product code into the same vendor-neutral fields. Its software revision does not populate firmware.

## Supported inputs

| Format | Required producer output | Evidence interpretation |
|---|---|---|
| `nmap` | Native `-oX` XML. The export can include several IPs. | Per-port states and allowlisted service names; a service table label is a hypothesis and a probed name is a tool claim. Scan arguments, hostname, MAC, banners, script output, OS guesses, and CPEs are ignored. |
| `tshark` | Wireshark packet dissection JSON, TShark `-T json` including the field-only form, or TShark field-only `-T ek`. | Scoped packet sources/destinations and supported dissector labels. Ambiguous encapsulation or malformed frames do not promote a protocol. The output excludes payload and peer addresses. |
| `zeek` | JSON Lines from `conn.log` with `LogAscii::use_json=T`. | Scoped flow originator/responder and allowlisted entries in `service`. Protocol logs and signatures can be kept separately for manual review. |
| `suricata` | EVE JSON Lines with `flow` records. | Scoped endpoints, flow times and allowlisted `app_proto` labels. Alert and transaction events never become findings. |

For a compact TShark export from a local capture, use:

```bash
tshark -n -r local.pcapng -T json \
  -e frame.protocols -e frame.time_epoch -e ip.src -e ip.dst \
  -e ipv6.src -e ipv6.dst -e tcp.srcport -e tcp.dstport \
  -e udp.srcport -e udp.dstport -e _ws.malformed > tshark.json
```

The workbench reads the export locally and never invokes the producer. Only the exact authorized target IP enters the inventory. No-match files are listed without endpoints if another source matches. A run with no matching source fails without emitting a successful report. Eight source files per assessment are accepted, each up to 2 MiB. Imports with more than 8,000 packet or line records per file, or over 128 distinct scoped endpoint observations, are rejected. Use time slices or display filters for large captures. Each receipt records a SHA-256 digest, origin, producer, observed time range when exposed, and match status. References are local receipt identifiers. Several exports can derive from a single capture, so multiple formats do not establish independently verified identity. Packet endpoint roles describe observed directions. Open and closed states in inventory files are historical claims.

Vendor-neutral catalogs support exact additional `selectors` keys for `hardware_model`, `cpu_model`, `hardware_revision`, `order_number`, and `product_code`. Vendor and family must match, and the firmware range is lower-inclusive and upper-exclusive. Missing or conflicting selector values yield unverified identity. Mixing simulated and real claims cannot complete an applicability match. The existing CSAF research import stores references independently. Candidate status never confirms a vulnerability.

## Recorded acceptance fixtures

- Nmap 7.95 supplied XML from one TCP connection to a loopback-only ephemeral listener. The original XML structure was retained and the command-line path was removed.
- TShark 4.4.19, Zeek 8.0.12 and Suricata 7.0.10 consumed `synthetic.pcap` offline. It has 45 generated packets. The three TShark/Wireshark JSON shapes were recorded. The EVE fixture retains the six flow lines, omitting non-flow events and environment metadata in stats.
- The capture ground truth is classic S7, Modbus TCP, MQTT, and HTTP. It also contains a transport-only connection on TCP/502 and an out-of-scope flow. There are four expected protocol labels across producers, all present, without extra labels in this corpus. Zeek and Suricata each label the same three application protocols. TShark additionally labels S7. The test checks hashes, scope exclusions, parsed roles, explicit port-table hints, duplicated files, malformed/ambiguous frames, and report citations. This is a fixed fixture comparison and does not estimate accuracy on operational traffic.
