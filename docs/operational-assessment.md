# Operational assessment

Run `otsafe`, choose **Operational assessment**, enter the exact authorized IP and review the scope. Full is the first-run default. The ordinary workflow acquires evidence from a visible, approved passive source when available. The optional active TCP port enables a separate single connection attempt. The scope displays the operation and destination before work starts.

### Automatically available sources

The managed Linux collector starts and stops the optional system `tcpdump` with an exact-host TCP/UDP filter. It reads up to 1,024 packet headers and bounded prefixes for three seconds, using existing capture privileges. Packet bytes stay in memory and reports retain derived observations. An exact loopback IP can use `lo` without configuration. For a remote target, bind a dedicated local interface with authorized visibility of the target traffic, such as a switch mirror or TAP. The collector leaves promiscuous mode under the network administrator's control and reports missing permissions, missing packets and packet loss where available.

```bash
otsafe config source "$authorized_ip" --interface "$approved_interface" --diagnostic /path/to/device.nodeset2.xml
otsafe "$authorized_ip" --review
```

The interface and local diagnostic path can be registered independently. The operator then needs only the target IP and scope approval. A registered OPC UA DI NodeSet2 engineering export is bound by the operator to that IP. The parser reads supported device and software fields and discards serial numbers. It never uses the export to open a live vendor session. Keep the export current through the approved engineering or asset-management system. Use `otsafe config source "$authorized_ip" --remove` to revoke the binding. Back up the adjacent `config.json.sources.json` alongside the existing operator configuration. The separate file keeps older installers and rollback versions compatible.

An IP alone does not provide passive visibility of a remote switched network. If the assessment host cannot see the target traffic, use an approved mirror/TAP, the external monitor receipts below, or authorized engineering exports. A silent service remains outside traffic coverage even on a valid observation interface.

The evidence inbox is `evidence/<canonical-IP>/` beside the operator configuration file. Place approved exports for that IP there as local regular files. Supported inputs include Nmap XML, TShark, Zeek and Suricata exports, supported packet captures, engineering records and published CVE Record Format 5 documents. Full and Interactive can also reuse eligible saved evidence when the inbox supplies none. See the [inventory format guide](inventory-evidence.md).

For an approved external monitor, configure an exact-IP receipt directory at `monitoring/<canonical-IP>/` beside that same config file. Have the recorder write a temporary hidden file and atomically rename each completed export into that directory. The authorized passive run allows three seconds for external receipts and processes both directories together. The aggregate limits are 32 files, 32 MiB and 1,024 imported inventory rows. Coverage identifies rejected inputs and the absence of monitor receipts. The passive workflow generates no target traffic.

Without a configured monitor, Linux can inventory TCP listeners and unconnected UDP sockets explicitly bound to the exact loopback IP in the assessment process's namespace. Reports distinguish local bindings, observed TCP responses, UDP reply patterns, imported decoder observations and recorded protocol exchanges. Silent services are outside passive traffic coverage. When no eligible source covers a remote IP, the report records a partial assessment with the missing prerequisite.

With explicit `--advisories-online` approval, the workbench can retrieve one already correlated public CVE record and compare the official record with local identity evidence. The request sends only the public CVE identifier to the official endpoint. A product without an associated local CVE record still needs a curated advisory source. By default, research uses cached or supplied records.

- **Quick** summarizes the current run's connectivity and any explicitly supplied files.
- **Full** reviews supplied or eligible saved evidence for protection and advisory applicability and shows missing prerequisites.
- **Interactive** lets you explore the evidence with Copilot, attach more evidence and optionally select offline reviews.

The inventory separates endpoint state, port-table hints, external probe claims and decoder labels. It preserves rows for industrial, general-purpose and unidentified services within the importer limits. An endpoint labeled by a historical capture does not establish a current service or exact hardware identity. A published CVE record is compared locally using supported product and firmware rules. Applicability remains a candidate for verification.

- **Offline** processes local files with no target connection. This is appropriate for historical or anonymized addresses.
- **Live with evidence** reviews the same files and allows only the already authorized bounded TCP connectivity observation. For a first-run public IP, CLI users must explicitly opt in and approve. A TCP observation does not identify a protocol, manufacturer, hardware or firmware.
- **Industrial Test Lab** remains a separate auxiliary activity. Label its exports `simulated`.

```bash
otsafe "$target" --offline --evidence-bundle /path/to/assessment.json
otsafe "$target" --tcp-port "$approved_port" --allow-public --review
otsafe "$target" --tcp-port "$approved_port" --allow-public --approve \
  --evidence-bundle /path/to/assessment.json
```

The public workflow example requires applicable authorization for that address and port. Use the existing saved-scope workflow when appropriate. Keep capture files, diagnostic exports and asset records in their authorized location. No manufacturer information is required to submit an assessment.

Attach files directly from the workbench to use supported exports without a manifest. Use an optional manifest to declare which files came from the same acquisition or to record additional provenance.

## Optional manifest

Place the manifest and evidence files in one directory. Member entries use local filenames. Compute each SHA-256 with `sha256sum -- FILE` and copy the digest to the corresponding entry. `acquired_at` is the original acquisition timestamp with timezone. It is not the day on which a derived export was created. Copy the exact authorized IP into `target`. This is an abridged shape; replace each placeholder before use.

```json
{
  "schema_version": 1,
  "target": "192.0.2.10",
  "sources": [
    {
      "acquisition": "maintenance-capture-01",
      "channel": "traffic_capture",
      "format": "tshark",
      "origin": "operational",
      "acquired_at": "2026-12-02T10:15:00Z",
      "path": "traffic.json",
      "sha256": "<source-file SHA-256>"
    }
  ],
  "cve_records": []
}
```

Files from one acquisition share the same identifier, channel, origin and time. Give TShark, Zeek, Suricata and classic PCAP derived from the same capture the same acquisition ID. Repeated files cannot be supplied under new acquisition identities. The same bytes checked against the digest are passed to the parser. Receipt references, hashes and times are persisted. Paths, peer addresses and payload are excluded from report projections.

| Format | Channel | Input |
|---|---|---|
| `nmap` | `network_inventory` | Existing native Nmap XML adapter and exact IP matching |
| `tshark` | `traffic_capture` | JSON packet dissection, field-only JSON or EK. Accepts exports derived from classic PCAP and PCAPNG |
| `zeek`, `suricata` | `traffic_capture` | Existing JSON conn.log and EVE flow records |
| `pcap` | `traffic_capture` | Bounded classic PCAP, currently Ethernet or raw IP. Convert or export selected PCAPNG packets with Wireshark/TShark outside the workbench |
| `nodeset2` | `device_diagnostic` | OPC UA NodeSet2 DI export with populated properties. Optionally select the exact `object_node` when several device objects are present |
| `asset-csv` | `asset_inventory` | UTF-8 header with `ip_address` plus supported industrial fields. Include one populated row for this target. Use an engineering inventory export projected to these columns |
| `industrial-json` | `asset_inventory`, `device_diagnostic`, `configuration_export` | Existing target-bound industrial JSON evidence, projected from the authorized vendor diagnostics or configuration export |

Each file has a bounded size. The bundle contains up to 12 sources. Asset CSV matches one exact IP and common supported fields such as `manufacturer`, `device_category`, `product_family`, `hardware_model`, `cpu_model`, `order_number`, `hardware_revision`, `firmware`, `software_version`, `protocol_family`, `security_configuration`, `encryption` and certificate metadata. Native proprietary Siemens project or TIA export parsing requires a documented format and verified example. Use a normalized diagnostic projection in the meantime, keeping the original privately for comparison.

## Interpret the results

The Network view separates historical evidence from current TCP observations. A TPKT/COTP envelope does not establish a specific application. Inventory and diagnostic fields preserve individual observations. Device fields can be missing, conflicting, stale, associated with one acquisition, or corroborated across recent acquisitions from separate channels. The freshness window is 30 days. A recent re-export cannot make older observations current. Corroboration depends on the operator's acquisition declarations and does not attest to a device. Simulation stays outside operational device and advisory decisions.

The optional `cve_records` list names local published CVE Record Format 5 JSON files. Candidate evaluation requires exact vendor and model or family labels, recent operational firmware evidence, and a supported unambiguous numeric version rule. Some official records express product or version applicability in prose. The evaluator preserves uncertainty for unsupported clauses, including complex ranges and platform qualifiers. Recognized outcomes are unmatched product, insufficient evidence, potential applicability and explicit version exclusion. The workbench records the digest of the local CVE file and provides the canonical public reference. It does not authenticate local copies, independently verify physical hardware or automatically confirm vulnerabilities.

For an owned laboratory device, collect the normal device identification and security configuration from the vendor's official engineering interface. Use separate acquisitions for that diagnostic export, the engineering inventory and the passive network capture. Review model, CPU, order code, hardware revision, firmware, protection configuration and certificate fingerprint against the original engineering data. Resolve conflicts using a fresh independent export before deciding applicability or planning remediation. If the input evidence cannot establish a field, report it as unknown.

[RC9 public evidence validation and RC8 comparison](rc9-validation.md).
