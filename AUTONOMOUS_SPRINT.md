# Autonomous engineering sprint

Baseline: RC.5, `42975cca1a6a6f90c46e768b40466dedba6855f7` on `feature/v2-foundation`. RC.5 is a public prerelease. Its release workflow passed native x86_64/AArch64, Debian and loopback simulator validation. PR #4 remains the draft review surface.

## Initial audit and priorities

| Priority | Area | Observed deficiency and next action |
|---|---|---|
| P0 | Managed updater and distribution | RC.5 provides fixed-origin downloads, digest verification, archive validation and rollback. Installer, integrated update and standalone rollback do not yet share one installation lock. Audit replacement failure handling and exercise the real RC.5-to-RC.6 path. |
| P0 | Assessment and scope | Target plans, policy and the bounded TCP engine are separate. Preserve that boundary. Put simulated assessments through the same offline session and report pipeline. |
| P1 | SQLite and startup | Every store construction takes a write lock, even for dashboard and history reads, and scans all sessions to backfill assets. Copilot conversation reads decode the full report simply to check session existence. Measure the effect and preserve rollback compatibility. |
| P1 | Protocol registry, Siemens and captures | The registry distinguishes catalog declarations from simulator support. The capture adapter recognizes a COTP confirmation but does not recognize a matched Modbus response, and its payload signal does not distinguish conflicting observations on a flow. Extend safe offline coverage. Existing Siemens and OPC UA DI imports remain separate and available. |
| P1 | Lab and operator journey | HTTP, verified HTTPS and optional Mosquitto exercise loopback transports. Operators must save a lab record, switch pages, enter its path and review scope again to get a report. Add a direct, explicitly reviewed offline path. Evaluate another isolated, read-only protocol adapter. |
| P1 | Research and copilot | Connectors have strict public-CVE egress. Their cache can hold stale records. The deterministic copilot can explain a generic field but its numeric citations reference only legacy facts. Make report evidence and the copilot use common references. Improve reading selected research records within the terminal. |
| P1 | Terminal and reports | RC.4 keyboard/layout regressions run in the current suite. The dashboard reads persisted runs and the report tabs expose structured evidence. Test the complete synthetic operator journey and preserve PDF through browser printing. |
| P2 | Web and CLI | The optional Web listener is restricted to loopback and uses per-instance authorization. Preserve CLI and Web schemas while supporting additive evidence changes. |
| P2 | Dependencies and CI | Keep mandatory runtime dependencies small, keep simulator and AI dependencies optional, and use the native release matrix plus browser and installer smokes. Review publishable archives and verify anonymous downloads. |

No physical equipment or internet-facing industrial target will be contacted. Application-layer interactions stay within synthetic loopback simulators. Passive capture evidence never authorizes or confirms physical-device identity.

## Cycle 1 — Faster history and an offline lab-to-report journey

- Reading an upgraded database now avoids writer acquisition and history backfill. A new ordered index is installed once. Existing databases retain schema version 2 for rollback compatibility. Asset summaries also include historical runs without an auxiliary asset row.
- Conversation lookup validates a session by indexed ID instead of loading its report. CLI help defers importing the assessment engine. History accepts an asset filter.
- A completed Lab validation can open a scope review and produce a normal persisted assessment and readable report without manually handling JSON. The review defaults to Decline. The new interaction exposed an existing modal focus defect. Tab and Shift+Tab now work in modal dialogs.
- Local comparison on the same x86_64 executor and a 10,000-session synthetic database. History open and list median changed from 4.60 ms to 0.49 ms over 18 calls. Conversation lookup for a 150 KB report changed from 0.39 ms to 0.07 ms over 30 calls. CLI help from 76.92 ms to 58.30 ms over seven subprocess launches. These are local medians, with no native ARM latency claim.

## Cycle 2 — Bounded Modbus intelligence

- Implemented Basic Device Identification for a built-in synthetic loopback responder. The validated client checks transaction, unit and expected synthetic vendor/product/revision. Firmware stays unknown for this adapter.
- Classic PCAP now recognizes a complete request/reply pair through scoped endpoints, transaction and unit within a bounded correlation window. The report retains structural observations, including multiple structures seen on one flow, and does not retain Modbus object strings. Truncated, unmatched and stale frames were tested. Existing COTP and OPC UA fixture tests remain intact.
- Focused validation recorded 33 passed with Mosquitto skipped in the regular local environment. The native optional lab jobs exercise Mosquitto separately.
