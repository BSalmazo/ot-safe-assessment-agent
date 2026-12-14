# Physical equipment readiness

Run `otsafe`, enter the authorized literal IP, and review the scope. Choose **Analyze local evidence offline** when working with existing files. Use **Add evidence file** or paste selected paths. A completed assessment also offers **Attach evidence**. This creates a linked offline report and retains the original assessment. For a reopened session with only a local alias, re-enter the original IP. The stored target binding rejects a different address.

The normal workflow does not ask for a manifest, an asset-registration file, a file digest or a converter command. The workbench recognizes the file contents, hashes the original bytes and validates the target where the format contains an address. Review the IP and selected files before starting. An OPC UA DI NodeSet2 file without a literal target address uses operator association. Review its original engineering context before using the reported fields.

## Evidence sources and next steps

| Information | Obtain it from | Available today and boundary |
|---|---|---|
| Current TCP reachability | Existing scoped TCP operation at the current vantage point | An approved first-run IP can produce one bounded connection attempt. A successful handshake establishes transport reachability. Service identity and device identity need other evidence. |
| Historical exposure and protocol labels | Existing authorized monitoring exports, a protected capture point, Nmap XML or traffic logs | Exact-target historical rows, decoder labels and framing are attributable to receipts. Several renderings of one selected capture remain one conservative traffic group. |
| Siemens S7-1200 and S7-1500 CPU identity and configuration | TIA Portal **Online & diagnostics** module identification, an independently verified hardware inventory, and the reviewed engineering project for protection settings | Use the applicable Siemens system manual or device firmware documentation. Export or transcribe the permitted identity fields into scoped CSV or the normalized diagnostic format. Protection configuration needs evidence of the actual applied project. Native proprietary TIA export parsing, online S7 Plus and physical interoperation remain unverified. |
| Generic Modbus device identity | The specific manufacturer’s documentation, engineering export or a legitimately recorded Device Identification response | Basic Device Identification can supply reported vendor, product code and revision when supported. The meaning of the revision is vendor-specific. Workbench device-identity operations remain inside its auxiliary isolated lab. |
| OPC UA device identity and endpoint security | OPC UA Device Integration properties, official engineering exports and authorized endpoint configuration records | Direct OPC UA DI NodeSet2 can supply manufacturer, model, hardware revision, software revision and product code when populated. A NodeSet does not demonstrate the live security mode, certificate authenticity or firmware. |
| Physical and firmware inventory | Official engineering station data and independently maintained asset inventory | The workbench recognizes an IP-bound CSV with documented identity columns or normalized diagnostic JSON. Missing and undated fields remain visible. A nameplate or independent engineering reference is needed for ground truth. |

Primary reference documents are the [Siemens S7-1200 system manual](https://support.industry.siemens.com/cs/document/109814829), the [Siemens S7-1500 system manual](https://support.industry.siemens.com/cs/document/59191792), the [Modbus application protocol](https://www.modbus.org/docs/Modbus_Application_Protocol_V1_1b3.pdf), and [OPC UA Device Integration](https://reference.opcfoundation.org/DI/).

## What the importer accepts

- Classic PCAP, and PCAPNG processed by the optional distro-installed `/usr/bin/tshark`. A file up to 32 MiB can be selected. Captures over 8 MiB use a bounded prefix of at most 20,000 frames through offline TShark and have a sampling receipt. Small classic PCAP retains the existing bounded native parser. Oversized derived evidence requires a smaller time window. The converter reads the selected file and sends no packets. Provide a saved export from an operator-authorized monitor or mirror port. The workbench does not capture from interfaces.
- Nmap XML, TShark/Wireshark JSON or EK, Zeek conn.log JSON or standard TSV, and Suricata EVE flow JSON Lines. Exact target matching and allowlisted metadata projection exclude unrelated endpoints, payloads, and capture secrets.
- OPC UA DI NodeSet2 XML, asset CSV, normalized industrial evidence JSON, and optional published CVE Record Format 5 JSON. CSV accepts the supported normalized identity columns and common aliases such as `IP Address`, `Device Model`, `Firmware Version`, and `Order Code`. Unrecognized columns are excluded, including serial numbers.
- Byte-identical files are skipped. A capture and its exports may be distinct files but still contribute one direct-import traffic group. Automatic grouping does not establish independent corroboration. Missing acquisition dates stay undated and cannot support firmware freshness. Use the advanced manifest only when independently established provenance or acquisition grouping needs precise declaration.

```bash
otsafe "$target" --offline \
  --evidence /path/to/authorized-capture.pcapng \
  --evidence /path/to/asset-inventory.csv
```

[Advanced manifest and CVE formats](operational-assessment.md).

## Validate an owned device

1. On the authorized engineering station, obtain the applicable module inventory and protection diagnostics for the exact PLC. Capture firmware, hardware revision, CPU, order number, and protection settings supported by the engineering software. Record the date and source. Keep access secrets and project/process data outside the evidence files.
2. Collect an independent authorized intake, such as a saved protected-network trace and approved asset inventory. Import these as the selected assessment files first.
3. In **Equipment validation**, choose the separate target-bound engineering reference CSV or normalized diagnostic JSON. It must come from an independent acquisition. You can also use `--engineering-reference FILE` with the CLI.
4. Review the report’s correct, incorrect, missing, conflicting, and reference-missing fields. Check protocol and protection against the original engineering interface. Confirm that the comparison never substitutes simulator output or upgrades a port hint to a device identity.
5. Keep the report and compare disagreements against a fresh engineering export. The workbench records a comparison against an operator-supplied reference. It does not authenticate that export or declare hardware interoperability. Physical validation of the operator’s PLC requires this outstanding local test.

The optional managed connectivity check still uses the existing authorization gate. Where a public port is reachable, review the access boundary and use a protected management network, an approved VPN, or firewall restrictions where appropriate.
