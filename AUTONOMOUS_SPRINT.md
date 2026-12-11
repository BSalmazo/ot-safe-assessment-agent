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

## Cycle 3 — Evidence-linked research and copilot

- The deterministic copilot cites numbered industrial observations in reports. Imported values and provenance remain outside the optional provider projection. Duplicate records collapse without erasing independently sourced conflicts.
- Distinct CSAF imports for one public CVE now coexist in the cache. An identical document re-import deduplicates by ID and official URL. The terminal research screen displays provenance, published and modified dates, remediation, and reference/applicability context. Control characters and bidi overrides are removed from normalized research display text and rejected in normalized industrial imports.
- The configured runtime pins were checked against the public OSV service. It returned no matches for the ten pinned PyPI runtime packages at the time of this sprint. This check covers known package advisories in that dataset.

## Cycle 4 — Upgrade integrity and release checks

- The public discovery path now requires GitHub SHA-256 metadata for the archive and for its manifest. The updater rejects a modified manifest even if the embedded bundle checksum is unchanged. Existing trusted-origin and archive member checks remain in force.
- RC.6 supports upgrading through the existing RC.5 manager. CI rehearses activation against a verified RC.5 bundle using controlled bytes. After publication the real RC.5 command upgrades through the public feed, with configuration, SQLite history and report preservation checked before and after rollback.
- Repeat the local history and CLI benchmark with `PYTHONPATH=. python scripts/benchmark-workbench.py`. Use the same interpreter, synthetic history and executor for a fair comparison.

## Remaining priorities

1. Validate additional maintained external simulators under isolated, authorized lab conditions. The new Modbus responder is a minimal fixture, with no external Modbus or physical-device claim.
2. Expand bounded passive parsing for explicitly supported stream and link formats. Current Modbus evidence assumes complete frames in individual segments. More protocol names alone would add no coverage.
3. Evaluate publisher attestations, formal verification of offline provenance, and a lock protocol compatible with old and new standalone installers. Concurrent integrated updates already share an exclusive lock.
4. Add performance samples on low-memory ARM hardware and optional, versioned diagnostics for file formats with durable public specifications. PDF currently uses browser printing from HTML.
