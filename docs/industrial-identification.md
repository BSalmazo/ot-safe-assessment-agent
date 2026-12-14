# Phase 05B · Offline industrial identification

The Workbench consumes two new types of evidence under the existing target scope. A TCP connection, a conventional port hint, a captured protocol structure and an independently validated service or industrial identity are separate claims. Independently validated remote service identity and direct PLC/simulator identity remain unavailable.

## Quick demonstration

```bash
otsafe assess 192.0.2.10 --asset-id sample-s7-1200 \
  --policy config/policy_target_fixture.yaml \
  --fixture data/target_fixtures/s7-1200.json --port 102 --mode full \
  --pcap data/identification_fixtures/synthetic.pcap --pcap-synthetic \
  --diagnostic-export data/identification_fixtures/diagnostic-manifest.json
```

For a registered target, the same offline options work after `otsafe TARGET`. On **New** in the TUI, enter the PCAP and manifest paths, mark the example capture synthetic and run the assessment. Inspect the **Siemens** tab. Both sources can be used without the base fixture in an explicit offline request; the report can be partial because no TCP port state was measured. Use `--format json` to consume the shared `identification` object. The PCAP and live TCP options cannot be combined. No operator model, firmware or manufacturer input is required.

The bundled PCAP has four frames, three scoped to the target. An outbound TCP flow has a structurally observed TPKT/COTP Connection Confirm. Another TCP flow has only a port-based hypothesis. The third scoped flow is UDP without a service classification. The diagnostic example imports three simulated observations: manufacturer, model, and software revision. Any firmware in the combined demo comes from the separate fixture, not from either new adapter.

## Identification capability inventory

| Capability | Evidence and family | Dependencies and environment | Validation and restrictions | Approval |
|---|---|---|---|---|
| TCP connection / conventional port hint | Existing scoped TCP request; any IP family supported by the adapter | Linux sockets, existing TCP profile | Previously tested on isolated IPv4 loopback; a connection is not a service identity | Exact endpoint and explicit live approval |
| Classic PCAP metadata | Target IP, transport endpoints, directions and timestamps; any device family | Python stdlib; local regular file | Synthetic Ethernet IPv4 and raw IPv6 fixtures; no packet transmission or application identity assertions | Registered target scope and approved local capture |
| TPKT/COTP response structure | Complete COTP Connection Confirm carried in a TCP segment; protocol evidence only | Same PCAP adapter | Structural match tested offline; no TCP reassembly, session reconstruction, device verification or S7 application decoding | Same offline approval |
| OPC UA DI NodeSet2 | Manufacturer, Model, HardwareRevision, SoftwareRevision and ProductCode where present; model-independent | Python stdlib; local XML and target-bound JSON manifest | Tested against a standards-shaped synthetic export; no validated export from a particular Siemens CPU or simulator | Registered target scope and operator-approved export |
| Offline Siemens identity and advisories | Previous normalized identity and advisory JSON | Python stdlib | Preserved. Can reconcile corroborating fields or retain conflicting values across sources. | Same offline scope |
| Independently validated service identity | Remote identity attestation or authenticated diagnostic source | No adapter | Unsupported | A future adapter requires separate scope and evidence policy |
| Direct PLC / PLCSIM identification | Industrial session or simulator runtime API | No adapter | Unavailable. No Siemens simulator or public/physical industrial target was used. | Separate controlled capability and simulator validation prerequisite |

## Accepted formats and safeguards

- **Classic PCAP v2.4**, little/big endian, microsecond/nanosecond timestamps, Ethernet (up to two VLAN tags) and LINKTYPE_RAW (101). Extracts IPv4 and base-header IPv6 TCP/UDP metadata. The parser skips unsupported or incomplete protocol headers, IPv4 fragments and IPv6 extension-header traffic. Nanoseconds are truncated to microseconds in normalized timestamps. PCAPNG, cooked link types, TCP reassembly and application metadata decoding are unsupported. Where the supported headers do not provide device/firmware metadata, those fields remain unknown. A COTP response does not imply Siemens or S7 identity.
- **PCAP resource limits:** 8 MiB, 4,096 packet records, 128 target flows and 128 scoped peers. Input is a regular non-symlink file. Invalid/truncated record framing is rejected. Peer IPs receive local aliases; payload bytes and authentication data are not exported or replayed. TPKT/COTP classification inspects only the bounded header structure.
- **OPC UA NodeSet2 XML**, the OPC Foundation UANodeSet namespace and Device Integration browse-name namespace. Properties must belong to a selected `UAObject` through `ParentNodeId` or inverse HasProperty. Inline String or LocalizedText values are supported. A standalone NodeSet can contain information model defaults, so values are imported claims. The adapter does not resolve references on the network or inspect credentials or serial numbers. Software revision stays distinct from firmware, and ProductCode remains distinct from MLFB.
- **Diagnostic manifest:** a JSON object with `schema_version: 1`, `target`, `asset_id`, a sibling XML filename in `nodeset`, optional `object_node` (required if ambiguous), optional timezone-qualified `observed_at`, and optional `origin` (`imported` by default, or `simulated`). Use a sanitized export with the relevant instance values and independently record why it belongs to the target. Native TIA project archives, proprietary diagnostic formats and raw engineering project imports remain unsupported.
- **XML resource limits:** 256 KiB for the manifest and XML individually, 4,096 XML elements, local regular non-symlink files, and no DTD or entity declarations. Source files are validated before use and the existing scope is checked before any file adapter or network operation.

Compared with using a bare TCP port hint, the synthetic capture now distinguishes a structural transport observation from a conventional port inference, and imports three additional diagnostic field observations with provenance. None of these observations confirms a real device.

## Library and platform review

[dpkt](https://github.com/kbandla/dpkt) provides Python packet parsers, including additional capture formats. [Scapy](https://scapy.readthedocs.io/en/latest/installation.html) provides a larger packet/capture toolkit; live features can involve platform dependencies and privileges. Both are viable evaluation candidates for broader offline decoding on AArch64, subject to pinning, resource-limit testing, and native CI. Neither was added or tested on ARM64. The implemented bounded subset uses Python 3.11/3.12 stdlib only. Its Linux file handling has no architecture-specific native package requirement.

## Siemens and simulator compatibility

| Family | Official documentation review and potential approach | Verified in 05B | Still required |
|---|---|---|---|
| S7-1200 | Consult exact firmware documentation in the S7-1200 manual collection and compare engineering online diagnostics with available read-only exports. Do not infer server metadata from a TCP port or assume the same options on each CPU or generation. | Generic offline protocol and DI schemas tested with synthetic inputs only | Obtain an approved vendor export for the lab CPU/firmware and determine what protected configurations expose. [S7-1200 manual collection](https://docs.tia.siemens.cloud/r/simatic_s7_1200_manual_collection_enus_20) |
| S7-1500 | Siemens documents OPC UA among product capabilities; exposure and permissions depend on configuration, license and firmware. Evaluate the installed CPU's diagnostics and modeled DI properties independently. | No physical CPU or firmware interoperability test | Validate engineering ground truth, export availability and permissible fields without changing protection. [Siemens S7-1500](https://www.siemens.com/en-us/products/simatic/s7-1500/) |
| S7-PLCSIM | Review installed release documentation and distinguish local project diagnostics from virtual Ethernet or server behavior. | Synthetic artifacts only | A licensed isolated installation and matching TIA project are needed before evaluating a real export. |
| S7-PLCSIM Advanced | Siemens documents virtual controller and integration functionality. Review the exact release and its supported local runtime interfaces separately from standard PLCSIM. Do not infer that a specific diagnostic property is exposed. | No runtime or simulator interface was available in this environment | Acquire an isolated licensed simulator host, verify SDK and simulator versions and validate a constrained read-only adapter against vendor ground truth. [Siemens PLCSIM Advanced](https://www.siemens.com/en-us/products/simatic/s7-plcsim-advanced/) |

Some Siemens Industry Support manual pages returned HTTP 403. No Siemens simulator, license or vendor-generated instance export was available to test a production adapter here. The OPC UA format and DI field selection follow the published information model; this does not establish server compatibility. [OPC UA NodeSet2](https://reference.opcfoundation.org/Core/Part6/v105/docs/F.2) · [OPC UA Device Integration](https://reference.opcfoundation.org/specs/OPC-10000-100/5.5) · [Classic PCAP](https://www.tcpdump.org/manpages/pcap-savefile.5.html) · [RFC 1006](https://www.ietf.org/rfc/rfc1006.txt)

## Practical laboratory validation guide

1. **Isolate and authorize.** Use a lab-only segment or dedicated virtual network with no routes into production or the internet. Use one owned CPU or one simulator instance at a time, disconnect physical process outputs where appropriate, and have an operator available. Record scope, allowed operations, safety window, target alias and literal IP. Test the synthetic fixtures before substituting a lab file.
2. **Collect evidence independently.** Use the approved engineering interface and established lab procedure to obtain a sanitized diagnostic export. Capture only approved traffic on the isolated segment and supply an appropriately filtered classic PCAP. These adapters do not initiate the underlying exchange. If the diagnostic tool does not produce compatible instance NodeSet2, use the existing normalized Siemens evidence format and retain provenance.
3. **Analyze offline.** Register the IP in an offline inventory profile, start an assessment with the resulting evidence files, and record the JSON report and local capture/export checksums. Compare scope, timestamps and protocol observations to the acquisition notes. A malformed file, unexpected host, configuration change or protection restriction is a stop condition. Do not switch to a broader or less protected mechanism.
4. **Compare ground truth afterwards.** Ask the lab operator to compare recorded model, MLFB, firmware and protection mode with engineering diagnostics. Do not seed those values as required assessment inputs. Record separately whether fields were observed, declared, contradictory or missing. Fail compatibility validation if identity cannot be distinguished from an engineering default or a port inference.
5. **Gate any future active adapter.** Validate a documented read-only simulator API in an isolated compatible host first, without changing credentials or protection. Require explicit lab scope, operation budget, observable stop conditions and reproducible side-effect verification before any physical validation. Do not perform memory modification, CPU state changes or process control. Repeat independently for each family and firmware/protection combination.

Actual ARM64 execution, real lab capture compatibility and simulator interoperability remain pending. Approval applies to the scoped assessment and acquisition process; it never creates authorization for a new operation.
