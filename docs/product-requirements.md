# Product requirements · IP-first adaptive assessment

## Operator contract

The target input is one literal authorized IP. A registered asset name is a convenience alias. No manufacturer, device family, hardware or CPU model, firmware, software version or protocol is required to start. The operator chooses a scope and a trusted evidence source or permits a bounded observation. The engine selects the registered, applicable defensive steps. Choosing a check or requesting an explanation never expands authority.

Private addressing does not grant authorization. For TCP connectivity, the engine requires the registered asset, exact endpoint tuple, policy capability, approved run, applicable change window and budget. A globally routable address additionally needs `allow_public_tcp: true` and an exact host CIDR in the policy. Local operator registration exposes this as `--authorize-live --allow-public`. These checks validate declared authorization and scope. They do not prove ownership of the address. No public target was contacted during validation.

## Evidence and interaction

Each fact has a field, optional value, confidence, source and optional evidence reference. An absent value is **unknown**. A conventional port mapping or offline advisory match is **suspected**. A result from live TCP I/O is **observed** or **confirmed** for the narrow TCP claim. An imported or synthetic value is **declared** with its original provenance. A fact about connectivity cannot confirm an application protocol, manufacturer, hardware identity or vulnerability.

Initial state includes missing information and typed offline proposals. Observation events update that state. Reports carry facts, missing information, proposed/completed/blocked checks, interactive decisions, stop reason and unavailable capabilities. A declared device may have any subset of the supported identity fields. If family or firmware is missing, advisory matching is blocked. Configuration review remains a manual proposal while no approved configuration review adapter is available.

| Interaction | Current behavior |
|---|---|
| Review observations and missing information | Shared assessment events, CLI JSON, TUI findings and reports |
| Ask about identity, protocol, advisories or next steps | Deterministic `otsafe reports --show FILENAME --explain TOPIC`, independent of any AI provider |
| Review and select offline proposals | Existing interactive CLI and TUI. Selection is constrained to typed capabilities. In CLI terminal review, unselected choices are recorded as rejected. |
| Import additional evidence | Pass `--identity-evidence FILE` or use the TUI field for a new run. Imports must match both asset ID and IP. Conflicting identity is rejected. |
| Stop and obtain reports | Cooperative cancellation can save partial evidence collected so far. Budget and inconclusive observations yield partial reports. |
| Resume a saved run or change evidence in-flight | Planned; no persisted interactive job/session is implemented. |
| Free-form AI copilot and Web UI | Planned. The deterministic Brain reads assessment state without authorization authority. The separate optional inventory analysis API remains available. |

Example supplemental file for a mock registered target, with no service observations:

```json
{
  "target": "127.0.0.1",
  "asset_id": "loopback-fixture",
  "origin": "imported",
  "device": {
    "family": "siemens_s7_1500",
    "cpu_model": "Declared CPU",
    "firmware": "2.9.4"
  }
}
```

All declared identity fields are optional; the example values are not a device fingerprint.

## Siemens readiness criteria

Start with synthetic S7-1200, S7-1500 and PLCSIM evidence. Track hardware family and revision, CPU, firmware, protection configuration and simulator variant independently and allow each to remain unknown. The next Siemens implementation must justify identification sources with documented vendor or simulator interfaces, specify exactly what is read, distinguish compatible and unsupported variants, and surface partial or blocked results. Validate first with synthetic evidence and an isolated simulator. Do not equate opening TCP/102 with Siemens or with a CPU identity. A protected or unsupported controller is a blocked or unavailable capability, with no fallback to bypasses.

Active Siemens identification, login attempts, credential attacks, protection bypass, PLC memory changes and process-control operations are outside the current capability registry.

## Research and presentation

The independent research module reads a bounded local catalog. It supports declared provenance labels for Siemens ProductCERT, official vendor advisories, product documentation and CVE records, and exact matching of available family and firmware. Provenance labels do not verify a record. Manufacturer applicability, revision constraints, provenance validation, authoritative retrieval and versioned remediation guidance require later validation. A match is a hypothesis pending review.

`otsafe`, `otsafe TARGET` and `otsafe tui` work now. `otsafe web` returns structured unavailability and does not start a listener. CLI and TUI consume the same request, event and state projections. A future Web adapter should consume that contract without acquiring authority over transport. Keep optional providers and UI frameworks outside the core and retain Python 3.11/3.12 and Linux AArch64 as targets.
