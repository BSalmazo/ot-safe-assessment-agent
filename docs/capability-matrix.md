# Capability matrix

| Phase 05B capability | Status |
|---|---|
| Offline classic PCAP | Operational for bounded target-scoped TCP/UDP metadata and structural TPKT/COTP response classification. No live capture, replay, secret or firmware extraction. |
| OPC UA DI diagnostics | Operational for local standards-shaped NodeSet2 instance properties, imported or simulated. No native Siemens export or CPU interoperability validation. |
| Independently validated remote identity, live simulator adapter | Unavailable. Simulator and lab gates remain pending. |

See the [industrial identification guide](industrial-identification.md) for dependencies, prerequisites, provenance and compatibility by family.


| Phase 05 Siemens capability | Current status |
|---|---|
| Target-bound identity, per-field provenance, missing values and conflicts | Operational with normalized JSON and synthetic fixtures |
| Siemens applicability by model/MLFB, revision and numeric firmware range | Operational for local structured records; candidates remain unconfirmed |
| CLI and TUI Siemens views, defensive follow-ups | Operational on the shared IP-first assessment |
| Native TIA export parsing, raw PCAP decoder, live PLCSIM/PLC identification | Unavailable; no simulator or physical PLC validation recorded |
| Industrial write and process control | Prohibited |

| IP-first capability | Current status |
|---|---|
| Exact target and TCP scope | Operational for authorized lab endpoints. Globally routable IPs require additional opt-in and an exact host CIDR; public path exercised with test doubles only. |
| Adaptive facts, unknown fields and hypotheses | Operational in shared events, CLI JSON and reports, with a summary in TUI findings. |
| Supplemental device identity import and deterministic explanations | Operational for local files and registered explanation topics. No independently validated Siemens identity. |
| Local vendor and CVE advisory records | Operational as applicability candidates; live retrieval and content/firmware applicability verification are pending. |
| Siemens active read-only identification and Web UI | Unavailable. The Siemens phase must validate documented reads and simulator variants; the Web command returns unavailable. |

The [Phase 04 operator matrix](operator-workbench.md#capability-matrix) lists current console, TUI and configuration capabilities.

Baseline: `2b50e029a394a038a9ca7eee1b295f26ddf456bc`. The current column describes the legacy consolidation. See the [Phase 03 capability matrix](target-assessment.md#supported-capability-matrix) for the new target workflow. The legacy entries describe Phase 02B on `feature/v2-foundation`. Coverage marked **denial only** verifies the guard and says nothing about successful execution of the old feature.

| Baseline capability and entry point | Current status and reason | Dependencies | Security requirements and migration | Automated coverage |
|---|---|---|---|---|
| Passive inventory, correlation and risk · `src/agent.py --assets … --policy …`, `scripts/run_mvp.sh` | Improved · legacy wrapper and `agent.py inventory` share an offline use case | CPython, PyYAML | Asset ID and literal IP must match scope; all rows validated before processing; catalog entries remain declared evidence | Direct API, legacy subprocess CLI, scope failures, both offline smokes |
| Simulated banner · `--try-active-check`, `scripts/demo_simulation.sh` | Improved · report counts completed simulations | Core only | Explicit offline analysis profile and approval; no transport | Positive and negative approval tests, count assertion, offline smoke |
| Local JSON reports · `src/report.py` | Improved · atomic schema-v2 output and per-run provenance | Core and local filesystem | Generated references, fixed output fields, old result-list/counter keys; migrate consumers of asset labels and zone | Output semantics, synthetic marker, concurrency and interrupted replace |
| Target assessment · `agent.py TARGET`, preflight and chained stages | Temporarily disabled · former orchestration bypassed the current authorization boundary | Historically ping, Nmap, HTTP tooling and optional engines | Shared job and authorized transport first; migrate stages independently | Denial only; no successful equivalent target run |
| Ping, TCP and Nmap discovery · preflight and fingerprinting, `src/connectivity.py`, `src/nmap_scan.py` | Temporarily disabled · transport and endpoint binding missing | Historically ping, sockets and Nmap | Discovery-only scope, verified endpoint binding, time budget and cancellation; start with offline fingerprint inputs | Denial only for transport; scoped destination test doubles |
| HTTP recon and web exposures · target CLI, `src/recon.py`, `src/web_assessment.py`, WhatWeb/Nuclei options | Temporarily disabled · old requests lack required transport guarantees | Historically curl/stdlib, WhatWeb and optional Nuclei | Web/API-specific allowlist, TLS, redirects and bounded safe methods; migrate offline analysis before any transport | Denial only; redirects tested without network |
| CVE lookup · `--research`, `src/cve_research.py` | Temporarily disabled · no controlled lookup adapter | Historically NVD and SearchSploit | Start with trusted local advisory data and explicit provenance; separately review possible egress | Denial only for live lookup and subprocess |
| Lab proof and flag demos · `demo_lab_proof.sh`, `demo_ctf_flag.sh`, MVP network flags | Temporarily disabled · old demos started a listener and ran ungated clients | Historically HMI fixture, HTTP tooling | Migrate useful semantics to in-memory synthetic fixtures; keep explicit simulation labels | Denial only for old transport and flags; banner smoke covers a different feature |
| Lab objectives · `run_htb_objectives.sh`, `--run-objectives`, `src/objective_engine.py` | Requires migration · CLI reports unavailable; old action set exceeds Workbench policy | Historically curl/FTP/SSH, optional Paramiko | Review each action and keep only non-destructive, policy-approved semantics behind isolated fixture adapters | Denial only for HTTP, FTP and SSH; no success tests |
| Autonomous and aggressive modes · `--auto`, `--aggressive`, `src/auto_agent.py` | Requires migration · flags receive structured unavailability; the useful progress, findings and stop explanations can be preserved in defensive jobs | Historically target/tool chain and optional Brain | Migrate useful progress, findings and stop explanations to bounded defensive jobs; no reactivation of uncontrolled runner | Denial only for runner and helper entry points |
| Brain evidence interpretation · `--brain`, `src/brain.py` | Improved via Python API; Requires migration for CLI/other presentation adapters | Provider-independent protocol; OpenAI SDK optional | Explicit client selection, canonical numeric projection, validated evidence IDs; provider output stays advisory | Fake SDK, missing provider, failure, marker rejection and stable IDs |
| Brain chat · `--chat` and post-run prompt | Temporarily disabled · lacks session and outbound question policy | Historically OpenAI SDK | Job-scoped session and deliberate egress, projection and response review; preserve provider independence | Legacy status, fake analysis only; no chat functionality exercised |
| Brain secret sharing · `--brain-share-secrets` | Intentionally deprecated · incompatible with minimization | Historically OpenAI SDK | Preserve evidence references and never transmit raw secrets through the Workbench | Synthetic outbound and export markers |
| Operator output modes · `--operator`, `--quiet`, `--verbose` | Requires migration · former outputs were coupled to target orchestration | Core for future presentation | Render common events and sanitized findings before restoring modes | CLI output and event contract; former renderers absent |
| Per-target state, memory and audit logs · `src/state.py`, `src/knowledge.py`, logs and `--no-learn` | Requires migration · no legacy read/write side effects in the passive runner | Local filesystem | Versioned job history and transactions; retain old artifacts for explicit, redacted migration | Atomic and isolation tests for current runs; legacy history migration untested |
| Standalone synthetic HMI · `scripts/lab_hmi.py` | Operational as standalone fixture; excluded from Workbench runs | Python stdlib | Loopback only and synthetic data | No live listener exercised |
| Runtime package bootstrap · old root `agent.py` | Intentionally deprecated · install explicitly; local `doctor` reports state | pip only for installation | No network or subprocess during import or diagnostics | Audit hooks and doctor tests |
| Separate installers and CAI comparisons · `update`, `scripts/update_linux.sh`, CAI scripts | Operational code retained as separate utilities; current integration unverified | OS packages and external tooling | Invoke separately from assessments. Install only reviewed versions and artifacts | No installers or external services exercised |
| S7 protocol client, PLCSIM integration and TUI/Web UI | Not implemented at baseline or Phase 02B | Future adapter, simulator and UI choices | Begin with passive inventory and provenance; keep authorization and presentation separate | Passive synthetic inventory only |

## RC.4 operator capabilities

| Capability | Status and limits |
|---|---|
| Unified terminal workbench | `otsafe` opens a responsive dashboard and keyboard sidebar in an interactive terminal. CLI automation and optional loopback Web use the shared engine. |
| First-run assessment | Enter one IP, review its exact port and limits, and explicitly authorize one run. Plans are ephemeral. Declining causes no target traffic or asset creation. Public scopes receive explicit approval in the same view. |
| Network observations | One TCP connection attempt by default. Service and protocol hints remain hypotheses unless supported by evidence. No application payload is sent. |
| Sessions, assets and reports | SQLite persists approved runs, evidence and decisions. Reopening a workspace is local. Linked CLI/Web reruns require a registered scope and revalidation. |
| Copilot and defensive follow-ups | Offline typed explanations, evidence references and manual review decisions. The optional OpenAI integration remains CLI opt-in. |
| Advisory research | NVD, CVE Services, KEV and EPSS with cache and explicit public lookup. ProductCERT and CISA ICS use local CSAF. Candidates are separate from confirmed findings. |
| Siemens and other OT identity | Normalized imports, PCAP and OPC UA DI evidence are supported offline. Remote identification, physical PLC interoperability and live PLCSIM operations are unavailable. |
| Updates | Optional anonymous GitHub check. Approval displays a SHA-256-gated upgrade command using the managed installer. Installation is run by the operator. |
| Human-readable reports | Existing reports open as summaries and tables with expandable evidence. Raw JSON, HTML and CSV are available in Advanced. |

## RC.5 industrial protocol registry

| Protocol family | Ordinary target workflow | Offline analysis | Local simulator |
|---|---|---|---|
| HTTP / HTTPS | Bounded TCP only | Generic device evidence and separately recorded protection, TLS and certificate metadata | Synthetic HTTP health response and verified HTTPS using Python/OpenSSL |
| MQTT | Bounded TCP only | Generic metadata | Eclipse Mosquitto clean MQTT 3.1.1 handshake |
| MQTTS, Modbus TCP, EtherNet/IP/CIP, BACnet/IP, DNP3, IEC 60870-5-104, IEC 61850, FINS, MELSEC | Transport and network constraints catalogued | Normalized operator records only | Unavailable |
| Siemens S7 / S7comm Plus | Bounded TCP only | Existing normalized Siemens metadata, with TPKT/COTP observations for S7-related captures. No S7comm Plus decoder. | Unavailable |
| OPC UA | Bounded TCP only | Existing OPC UA DI diagnostic export plus imported security mode evidence | Unavailable |
| PROFINET / EtherCAT | Layer 2 constraints catalogued | Normalized operator records only | Unavailable |
| Unknown | No application operation | Explicit unknown identity and protection state | Unavailable |

`otsafe protocols` provides the full typed registry. [Industrial lab and evidence guide](industrial-lab.md)

## RC.6 additions

| Capability | Validated behavior | Limits |
|---|---|---|
| Modbus TCP | Basic Device Identification against the built-in loopback responder. Offline matched request/response evidence from complete classic-PCAP frames. | No register operations, live target Modbus requests, stream reassembly, or external/physical Modbus compatibility claim. |
| Lab-to-report | One reviewed offline workflow from a completed isolated simulator validation to saved session, report and copilot. | No protocol operation is replayed during assessment. |

## RC.7 validated additions

| Capability | Evidence and scope |
|---|---|
| External Modbus TCP | PyModbus actually served Basic Device Identification on loopback. The independent wire decoder agreed with returned vendor, product code and revision. |
| OPC UA diagnostics and protection | asyncua actually served read-only DI and synthetic vendor properties in plain and pinned SignAndEncrypt sessions. Firmware can be distinguished from software revision. |
| Offline protocol structure | Bounded split and reordered Modbus, OPC UA HEL/ACK and clean MQTT handshakes. Identity, encryption and firmware cannot be inferred from these envelopes. |

## RC.8 integration matrix

[RC7-to-RC8 comparison and technology decisions](architecture-integration-review.md#rc7-to-rc8-results). [Formats, bounds and operator workflow](inventory-evidence.md).

## RC.11 IP-first development

| Capability | Behavior in the assessment workflow | Boundary |
|---|---|---|
| Current connectivity | One independently authorized TCP connection attempt with the scoped IP and port shown before approval | Transport observation only |
| Saved inventory and identity | Full and Interactive can reuse eligible original evidence from the exact IP. Inventory retains industrial, general-purpose and unidentified rows within importer limits. | Historical provenance and simulator isolation are preserved |
| Official advisory correlation | Approved published CVE records are compared offline against recorded product and firmware. Saved comparisons require unchanged recent identity. | Potential applicability requires independent verification. Automatic online retrieval is unavailable. |
| Continuation | Reports and the deterministic Copilot use the current inventory, identity gaps and available advisory evidence | Recommendations and offline reviews carry no transport authority |
