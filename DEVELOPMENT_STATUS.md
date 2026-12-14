# Development status

Audited baseline: `2b50e029a394a038a9ca7eee1b295f26ddf456bc`. Development branch: `feature/v2-foundation`.

Phases 01–05B established scoped IP-first assessment, offline evidence, bounded TCP observations and Siemens evidence normalization. Phases 06–11 added public research connectors, deterministic copilot, optional OpenAI, SQLite sessions, local Web, export and offline distribution. RC.2 added CPython 3.13, Debian 13 validation and managed rollback.

RC.3 makes the terminal workbench the interactive entry point and adds one-run authorization, automatically recorded assets, shared workspace navigation, session reopening, follow-up decisions and an explicit public release checker. Release validation runs on the immutable tagged commit. The operator guide and capability matrix document supported and unavailable workflows.

Remote Siemens identification, physical PLC interoperability and simulator interoperability remain unavailable. Automated assessment tests use simulations and isolated services.


RC.4 redesigns the terminal navigation, dashboard, scope review, run status, copilot and report viewer. Textual interaction tests drive real key events, navigation, resizing and report access. The release matrix covers Linux AArch64 and x86_64 on Python 3.11, 3.12 and 3.13.5, with a Debian 13 AArch64 upgrade test from the public RC.3 bundle. No assessment transport changes were introduced.

RC.5 adds vendor-neutral industrial evidence, encryption and certificate metadata, local advisory matching, an isolated simulator registry and a managed updater. HTTP, verified HTTPS and optional Mosquitto use loopback adapters. Remote lab validation compares imported synthetic records without sending target traffic. The native release pipeline includes isolated simulator checks and a managed update rehearsal with the official RC.4 baseline.

RC.6 develops the operator workflow, persistence, offline structural evidence, research and managed update checks through separate checkpoint cycles. See [the autonomous engineering sprint](AUTONOMOUS_SPRINT.md) for before-and-after measurements and remaining work.

RC.7 extends actual simulator interoperability with PyModbus and asyncua, field-level benchmark results, bounded offline protocol reconstruction, and integration into the reviewed terminal assessment pipeline. See [the industrial lab guide](docs/industrial-lab.md).

## RC.8 strategic integration review

Implemented and exercised recorded Nmap XML, Wireshark/TShark JSON and EK, Zeek conn.log JSON Lines and Suricata EVE flow imports. Reports and offline copilot use exact-target scoped evidence receipts and shared provenance. The optional classic Python-Snap7 lab exercised two identification requests on its own loopback listener. The [architecture integration review](docs/architecture-integration-review.md) documents the RC7 comparison, practical tool selection, validation and limits. [Inventory input guide](docs/inventory-evidence.md).

Release archives build from an exported Git commit. Runtime reports and generated targets are explicitly excluded from source distributions. Artifact review rejected an initial local build that otherwise picked up ignored reports; those artifacts were never published.

## RC.9 operational evidence

Added acquisition-aware exact-target evidence intake and reports and copilot projections in the primary Operational Assessment flow. Validated on a sanitized public university HVAC capture, a separately published classic S7 status trace and published CVE 5.1 records. See [RC9 validation and comparison](docs/rc9-validation.md) and [operational input workflow](docs/operational-assessment.md). An independently verified operator diagnostic export is still needed to measure physical-device identity accuracy.

## RC.10 equipment validation readiness

Direct evidence selection removes manifest creation and checksum commands from ordinary assessments. The evidence workspace attaches local files to an existing target session, uses a fixed optional offline TShark conversion path, and compares against separate engineering references. See [measurements](docs/rc10-validation.md) and [the owned-device validation workflow](docs/physical-equipment-readiness.md). Physical-device interoperability remains unverified pending an authorized operator test.

## RC.11 operator remediation

Full and Interactive now expose evidence-dependent review outcomes and their missing prerequisites without changing live scope. The linked report projects verified same-target prior transport observations as history. Direct operational classic PCAP can retain the three reported fields from a matching Modbus Basic Device Identification exchange. The terminal has clear mode labels, compact controls and readable diagnostics. See [the operator comparison and practical evidence sources](docs/rc11-operator-review.md).

### IP-first addendum

The first-run mode is Full. After exact-target authorization, Full and Interactive reuse original approved evidence already stored for the IP. The latest eligible identity remains associated with its original advisory comparison. A separately saved inventory can fill an inventory gap without altering the identity basis. The lookup is limited to 20 recent eligible original sessions and requires no schema migration. Explicit file selections take precedence. Saved assessments, the current observation, decoder labels and simulated evidence retain distinct provenance.

The assessment retains scoped industrial, general-purpose and unidentified endpoint observations. The state, terminal, reports and offline Copilot describe useful continuation based on evidence gaps and recorded advisory applicability. Reused advisory comparisons are carried forward only when their original matching identity fields remain unchanged and recent. Earlier comparisons with stale or undocumented identity remain visible as history.

First-run active observation is limited to one scoped TCP connection attempt (TCP/102 by default). Broad network inventory, live device identification and online advisory discovery are unavailable in the IP-first workflow. An empty evidence workspace can only report the active TCP result until a supported source is added. Imported decoder labels describe historical observations. Potentially applicable CVEs require independent verification.

## RC.12 foundational assessment engine

The normal IP-first path authorizes passive inventory. It reads an exact-IP evidence inbox, can reuse eligible saved evidence, and inventories exact loopback TCP listeners and unconnected UDP binds through the local Linux socket tables. The reconciled state preserves original observations and records typed offline evidence reviews, engineering identity, advisory comparisons and evidence-dependent continuation. The pre-existing one-port TCP path remains an explicit option. A public advisory refresh is opt-in and accepts one CVE identifier already selected by a local product and firmware comparison.

The installed acceptance harness independently starts HTTP and Modbus lab responders, an unidentified TCP listener and an unidentified UDP bind. It records an HTTP monitor fixture and reconstructs a bounded packet fixture from the exchanged Modbus bytes. An engineering record supplies firmware separately from the reported Modbus device revision. Expected versus observed endpoint coverage, classification, module selection, advisory applicability, Copilot and HTML output are asserted by `scripts/validate-ip-first.py`. Remote inventory coverage depends on approved exports and saved evidence. The Linux socket table covers only exact loopback binds in the current namespace. Automatic online product-to-CVE discovery and active industrial identification remain unavailable.

## Network inventory milestone

The IP-first passive scope accepts actual capture receipts published by a separately authorized recorder into the exact-IP monitor directory during the assessment. Static evidence and monitor receipts are processed together, and invalid individual inputs are reported without discarding valid neighbors. Recorded TCP SYN/ACK responses and UDP reply patterns add transport evidence. Paired HTTP start lines and the existing Modbus parser identify recorded protocols without relying on default ports. The installed acceptance harness starts from an empty session store and an empty receipt directory. It compares genuine loopback traffic with the services configured independently by the lab. One silent listener tests the boundary of passive observation.

## Operational evidence acquisition milestone

The authorized passive assessment can now manage the collector itself. On loopback, the installed lab starts from an empty workspace, generates traffic only after the collector reports readiness, and feeds the captured evidence directly into the existing analysis stages. Remote acquisition requires an exact-IP source binding to an interface with approved network visibility and existing capture permissions. Optional registered OPC UA DI and structured engineering exports flow into device intelligence without a manual import at each assessment. No live vendor-session adapter or active discovery was added.

## RC.13 integrated product delivery

The ordinary scope offers four methods. Quick prioritizes a compact inventory and coverage summary. Full preserves current evidence plus separately identified earlier authorized inventory. Passive prevents target connections and online research. CTF / Isolated Lab is independently limited to loopback, uses passive acquisition and excludes local listener metadata. The acceptance workload generates real traffic after approval. Its silent service and an empty remote scope demonstrate missing visibility.

### Technology boundaries

| Technology | Role and packaging |
|---|---|
| Nmap | Existing XML inventory importer. No executable integration or redistribution. |
| Wireshark and TShark | Existing optional distro decoder for approved offline capture conversion. No capture execution via TShark. |
| tcpdump | Optional system collector with exact-target scope and bounded acquisition. The wheelhouse does not contain tcpdump. |
| Zeek and Suricata | Existing monitoring export importers. Their services and binaries remain operator-managed. |
| PyModbus, python-snap7 and asyncua | Existing optional isolated simulator validation. The default installation and ordinary target workflow do not depend on these packages. |
| CVE Services and NVD | Published product and version research. CVE identifiers are eligible for approved public lookup. |
| CISA ICS, KEV, FIRST EPSS, ProductCERT and CSAF | Existing public reference and approved advisory imports. These sources do not confirm a vulnerability on the assessed target. |

System tools and optional libraries retain their upstream licensing. RC13 ships the existing core and terminal wheelhouse. Its native Debian job tests the installed application, update and rollback.

## Initial Isolated Lab discovery

RC13 generated a passive Lab plan and denied active Lab requests. The initial discovery milestone used the existing TCP connector for a fixed, exact-IP port list in a Linux namespace with only a loopback interface. The planner displays the full list and budgets before approval. The engine checks namespace isolation and authorizes every port. Service names are conventional-port hypotheses.

The installed acceptance harness compares results with independently configured listeners in a disconnected namespace and checks for application payload.

## Managed Nmap orchestration

The Isolated Lab method now runs the distro Nmap executable and reuses the Nmap XML inventory importer. The fixed profile uses TCP connect scanning with name resolution, host discovery and scan retries disabled. Nmap's host timeout, OT Safe's process deadline, bounded XML, cancellation and the loopback-only namespace check apply to the invocation. The parser verifies the approved target and TCP port set before admitting the inventory. The report retains the adapter, tool version and XML digest as provenance. The existing single authorized TCP observation outside the Lab method continues to use the built-in connector.

The historical scanner remains disabled by its legacy-network guard. Nmap is optional and its absence is reported by Doctor. The managed profile follows the Nmap reference for [TCP connect scanning](https://nmap.org/book/man-port-scanning-techniques.html), [host discovery](https://nmap.org/book/man-host-discovery.html), [runtime limits](https://nmap.org/book/man-performance.html) and [XML output](https://nmap.org/book/output-formats-xml-output.html).


## RC.14 installed tool orchestration

The offline distribution ships a disconnected lab that installs its workbench from the verified wheelhouse and uses Debian's Nmap package. Doctor and scope review show Lab readiness. The report records managed Nmap provenance and Copilot treats application names as hypotheses. Native distribution validation compares three open ports and five refusals with separate ground truth and verifies that the out-of-scope listener receives no traffic. Release validation also exercises managed capture and official CVE correlation using documentary fixtures. Live production multi-service discovery and live vendor diagnostic sessions remain unavailable.

## RC.15 operator remediation

Full Assessment now previews evidence acquisition, distinguishes a run without observations from coverage, and exposes the bounded exact-port option on the main form. Release validation uses an isolated lab and TEST-NET without public assessment traffic. The Dependencies page and CLI share a reviewed package catalog. Python selections are stored as checked wheels and replayed offline during managed transitions. APT is an explicit Debian 13 administrator operation. Installed keyboard validation exercises both physical terminal escape sequences and Textual key events across window sizes.

## RC.16 operator experience

Assessment actions start on the compact IP-first form. The sidebar groups seven workspaces, with focused keyboard navigation and optional technical detail. The assessment engine records activity receipts alongside existing evidence and coverage. Results show the observed inventory and expose a separate report for provenance and exports. Debian administration can hand off to the OS sudo prompt in a separate terminal. The native release checks exercise the installed terminal at 80x24, 100x30 and 120x40 and preserve device and authorization boundaries.

## RC.17 functional assessment candidate

The IP-first review blocks an exercise when no supported acquisition is available. It checks the fixed lab prerequisites, local packet capture permissions, approved exact-IP evidence, and eligible saved coverage before approval. An approved collector that still produces no target evidence results in unavailable coverage.

The disconnected lab correlates its fixed eight-port Nmap observations with approved exact-IP workspace evidence. Packet-capture and decoder observations remain separate from port hypotheses, and evidence controls which review modules are selected. No industrial diagnostic request is added to an assessment. Official research currently recognizes a reviewed Siemens product family and selects a published CVE Services record from recent target-bound documentary identity. Online retrieval sends a public CVE ID only and requires explicit approval. Product versions and evidence freshness determine applicability, which remains separate from confirmed findings.

The terminal overview shows compact indicators and short execution receipts. Details continues to show full source provenance and review context. RC17 is an unpublished candidate.

## RC18 operator experience

The terminal assessment now separates scope approval, live execution, and results. The execution page uses the existing engine event stream, measured elapsed time and bounded cancellation. Results show nine metrics, a selectable inventory and direct paths to recommendations, Copilot, reports and export. The assessment method and existing authorization policies remain enforced by the shared engine. The dependency table retains the approved installation, repair and update actions.

The installed acceptance script captures ten screens at 80×24, 100×30 and 120×40. The disconnected fixture exercises real managed Nmap discovery, TShark correlation, a separately authorized loopback TCP check, unavailable preflight, and cancellation during managed tcpdump capture. Publication requires operator review.
