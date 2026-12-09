# Siemens S7 industrial intelligence

Phase 05B adds [offline classic PCAP metadata and OPC UA DI NodeSet2 import](industrial-identification.md). Native Siemens formats and remote identity remain unavailable.

Phase 05 processes target-bound Siemens evidence offline. The IP and the approved scope remain the assessment inputs. The operator can start with unknown manufacturer, family, model, CPU, MLFB, firmware and protocol variant. This module does not open an industrial session. The separately authorized TCP connectivity feature keeps its existing scope and yields protocol hypotheses only.

## Working commands

From the checkout, with `otsafe` installed:

```bash
otsafe assess 192.0.2.10 --asset-id sample-s7-1200 \
  --policy config/policy_target_fixture.yaml \
  --fixture data/target_fixtures/s7-1200.json --port 102 --mode full \
  --siemens-evidence data/siemens_fixtures/s7-1200-diagnostic.json \
  --siemens-advisories data/siemens_fixtures/advisories.json
```

Append `--format json` for the structured view. Add a second `--siemens-evidence data/siemens_fixtures/conflicting-firmware.json` to see an unresolved firmware conflict. For a registered target, the same Siemens options work with the short target command. In the TUI, select a registered target, set the Siemens evidence and catalog paths on **New**, start a **Full** assessment, and open **Siemens**. The CLI accepts up to eight evidence sources. The TUI accepts one Siemens document plus the legacy identity source per run.

## Architecture and identity

| Component | Responsibility |
|---|---|
| `src/siemens_identity.py` | Schema validation, target binding, source handling, normalization and multiple observations per field |
| `src/siemens_advisories.py` | Local structured advisory loading and exact applicability conditions |
| `src/siemens_intelligence.py` | Capability availability, confidence projection and defensive recommendations |
| Shared assessment and presentation adapters | Validate inputs before network I/O; emit state and present CLI, TUI and JSON results |

Identity fields are manufacturer, product family, product and CPU models, order number/MLFB, hardware revision, firmware and software versions, device name, communication interfaces, protocol family and variant, protection configuration and simulator variant. Each observation keeps its source, origin, optional timezone-qualified timestamp and generated evidence reference. Field status is unknown, unverified or conflicting. Independent validation has no producing adapter in this release.

A normalized JSON artifact declares `schema_version: 1`, `target`, `asset_id`, `source`, `origin`, optional `observed_at`, and a `fields` map. Fields can be absent or null. Use device aliases and sanitized metadata only. Serial numbers, process values, credentials, raw frames and project payloads are outside the schema. The file cannot claim `origin: live`. Normalization keeps equivalent numeric firmware forms together and retains independently supplied conflicting values instead of choosing a winner. Legacy device evidence remains visible under its existing provenance.

| Source label | Accepted input | Validation boundary |
|---|---|---|
| `operator_declaration` | Normalized JSON with `origin: imported` | Declared information |
| `normalized_diagnostic_export` | Sanitized metadata transcribed or transformed from an approved diagnostic export | Imported, unless explicitly simulated; no automatic native TIA export parsing |
| `sanitized_capture_metadata` | Target-bound metadata prepared by an approved offline capture workflow | No PCAP or packet decoding; a conventional port number cannot fill identity fields |
| `normalized_simulator_export` | Normalized simulator metadata or synthetic example | No simulator connection or variant validation |
| `synthetic_fixture` | Normalized test data with `origin: simulated` | Simulation only |

## Structured advisory records

The local catalog accepts Siemens `SSA-` identifiers, CVE identifiers, or synthetic `LAB-S7-` identifiers. Each record includes vendor and family, specific model and/or MLFB constraints, optional hardware revision constraints, numeric firmware minimum inclusive and upper bound exclusive, CVEs, severity, remediation text, publication and revision dates, and a source reference for non-synthetic entries. A record can identify different model/MLFB combinations by representing each distinct applicability scope in a reviewed catalog; repeated IDs in a single catalog are rejected, so split ambiguous scopes before import.

The evaluator checks each declared constraint. A hard mismatch is **excluded**. A missing, conflicting or ineligible source for a required field is **indeterminate** if there is no hard mismatch. An exact match is a **candidate**. Imported ProductCERT or CVE metadata must reference an allowlisted HTTPS origin. The application stores that reference locally and makes no network request or authenticity claim. Synthetic records are evaluated only against simulated evidence; they cannot affect an imported asset. CVSS, version ranges expressed as vendor prose, conditional mitigation and advisory authenticity require independent review. The normalized catalog is not a native CSAF or CVE JSON import utility.

In the sample report, LAB-S7-0001 is a candidate for synthetic model Lab 1200, MLFB LAB1200-A, revision A1 and firmware 4.4. LAB-S7-0002 is excluded at firmware 4.4. Adding the conflicting 4.5 source makes both results indeterminate; confirmed applicability remains false.

## Compatibility and simulator strategy

| Target | Verified here | Documented identification source to assess next | Unavailable or unverified |
|---|---|---|---|
| S7-1200 | Synthetic normalized diagnostics, typed hardware/firmware and advisory matching | Review vendor online diagnostics and authorized engineering exports for exact model/revision coverage. Compare output to offline project inventory. | Native export parser; direct read; physical identity |
| S7-1500 | Synthetic sanitized capture metadata; declared S7comm Plus variant | Review vendor diagnostics and available read-only metadata interfaces for each firmware and security configuration; inventory captures separately from device claims. | Raw capture decoding; protocol negotiation; authenticated/read-only interface compatibility |
| S7-PLCSIM | Synthetic normalized simulator manifest | Confirm which metadata is exposed by the installed version locally; compare simulator/project metadata with observed identity fields. | Simulator API, virtual networking and product-version compatibility |
| S7-PLCSIM Advanced | Schema can retain the declared variant | Assess the version-specific documented local runtime/engineering API in a separate isolated harness before selecting an adapter. | Runtime SDK, host OS, virtual adapter and Linux ARM64 integration |
| Unknown/future Siemens family | Partial identity and unrecognized protocol variant remain visible | Require documentation and approved evidence source before promoting the capability. | Live industrial identification |

For hardware, the source review should compare TIA Portal Online & Diagnostics module information and the applicable CPU manual with the engineering inventory. Treat the CPU web server and OPC UA as separate interfaces with firmware, feature and access prerequisites; an endpoint's presence does not establish identity coverage. For simulation, review the S7-PLCSIM and S7-PLCSIM Advanced manuals separately, since the Advanced Runtime API is not evidence that the standard simulator exposes the same interface. [Siemens Industry Online Support](https://support.industry.siemens.com/) · [Siemens ProductCERT](https://www.siemens.com/global/en/products/services/cert.html)

Start with the exact simulator product, version, host OS and license available to the lab. Compare a documented vendor-generated inventory with a normalized export and verify provenance/field coverage. Exercise disconnected, protected, unsupported and partial scenarios. Verify that more permissive metadata from one family or simulator is never assumed for another. Use the vendor manuals for the installed release and ProductCERT for advisory review, and retain sanitized fixtures for deterministic regression tests. This environment has no validated Siemens simulator; all Siemens-specific evidence validation reported here used offline fixtures. The Workbench does not implement credential attempts, protection bypass, PLC memory or logic changes, CPU state changes or arbitrary protocol operations.

## Physical laboratory validation plan

Before enabling an adapter, obtain asset-owner approval for the exact isolated target and documented read operation, record the firmware/MLFB and approved safety window, and verify physical isolation from production. Establish a trusted engineering diagnostic baseline and abort criteria with the operator. Run the smallest approved read-only compatibility check under observation in the simulator first, then confirm one laboratory model at a time against the baseline. Record protection mode, access limits, timing and partial/blocked outcomes without saving secrets. Any protected, ambiguous or unavailable capability remains blocked without fallback. A physical acceptance run is required before claiming support for that CPU/firmware combination.

## Platform

The Siemens module uses only the standard library and adds no native dependency. Evaluate Python/OS support, packaging, architecture, provenance and safety behavior before adopting any optional vendor SDK or protocol library. Host-side Siemens tooling may impose platform and licensing requirements that are independent of the Linux Workbench. Neither ARM64 execution nor interoperability with a physical PLC was validated for this phase.
