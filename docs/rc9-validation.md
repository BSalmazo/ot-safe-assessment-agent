# RC9 operational evidence validation

RC9 uses local evidence from public, previously recorded sources. No target traffic was transmitted. Public test data was analyzed locally and is excluded from distribution artifacts.

| Evidence | Measured result |
|---|---|
| [Anonymized university HVAC traces](https://github.com/gkabasele/HVAC_Traces) | The first public archive member, a 23,391,480-byte capture dated September 24, 2018, was sampled over its first 20,000 frames for the published anonymized S7 server endpoint. All 1,435 packets in the derived scoped slice matched the endpoint. TShark 4.4.19 JSON and EK each yielded 999 TPKT rows from the same acquisition. RC9 preserved the timestamps, classified the acquisition as stale, showed TPKT framing and left the application protocol and identity fields unknown. Capture truncation prevents an S7 application assertion in this derived slice. |
| [Public S7 status capture](https://github.com/ITI/ICS-Security-Tools/blob/master/pcaps/s7/s7comm_reading_plc_status.pcap) | TShark identified 144 classic S7 packets. RC9 retained one historical S7 decoder label with its source receipt. The classic PCAP projection retained 238 of 240 packets for the selected endpoint. The original acquisition setup and exact hardware/firmware ground truth were unavailable. |
| [CVE-2022-38465](https://www.cve.org/CVERecord?id=CVE-2022-38465) and [CVE-2023-3595](https://www.cve.org/CVERecord?id=CVE-2023-3595) | Published CVE JSON v5.1 records paired with the HVAC slice yielded insufficient evidence for both because the device and firmware were unknown. Four explicit hypothetical version vectors matched the intended rule results: Siemens 4.4.0 potential and 4.5.0 excluded for the named S7-1200 family; Rockwell 11.003 potential for the exact Series D product label; the Series A/B/C disjunctive version text remained insufficient. These vectors validate rule interpretation and do not describe an assessed device. |

## RC8 comparison

| Capability | RC8 | RC9 |
|---|---|---|
| HVAC slice | Zero application labels, four endpoint rows and 1,435 scoped PCAP packets. | Same application conclusion and packet count, plus attributable TPKT envelopes, original acquisition timestamps and grouping of both TShark exports and the PCAP. |
| Mixed-source identity | Value recorded, conflicting or unknown. | Separate operational and simulation cohorts, interval-based freshness, source channels, same acquisition and independent-channel corroboration. |
| Vendor diagnostics and asset data | OPC UA DI via explicit asset-bound manifest, normalized generic records. | One IP-bound manifest accepts direct DI NodeSet2, scoped asset CSV, normalized device/security diagnostics and the existing network formats. |
| Official advisories | Public lookups and separately curated normalized applicability lists. | Direct local CVE v5 record evaluation against exact recorded product and recent firmware, with explicit insufficient evidence and excluded version outcomes. |
| Operator workflow | Several separate advanced input fields. | Primary Operational Assessment screen with an evidence manifest directly below the target, historical/current separation and report receipt links. |
| Physically verified identity | Unavailable. | The public captures did not contain attributable manufacturer, CPU, model, firmware or protection ground truth. The user-lab comparison remains pending against authorized engineering exports. |

Full operational plant accuracy and physical-device interoperability require authorized, independently verified vendor diagnostics. The public HVAC corpus is real historical operational traffic, and the S7 status sample is a separately published reference capture. Synthetic inputs are confined to regression tests and are not part of the operational accuracy result.
