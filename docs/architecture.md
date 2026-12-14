# Foundation architecture

Phase 01 audited commit `2b50e029a394a038a9ca7eee1b295f26ddf456bc`. Phase 02B builds on the Phase 02 foundation and takes the passive inventory workflow as the foundation for future CLI, TUI and Web adapters.

```mermaid
flowchart LR
    CLI["CLI / passive compatibility wrapper"] --> App["assess_inventory"]
    App --> Policy["Scope and authorization"]
    App --> Core["Inventory, correlation, risk"]
    App --> Report["Allowlisted JSON report"]
    Report --> Atomic["Same-directory atomic replacement"]
    App --> Events["Run lifecycle events"]
    App --> Findings["Typed findings"]
    Findings --> Brain["Opt-in analysis client"]
```

| Module | Responsibility |
|---|---|
| `src/contracts.py` | `Asset`, `Scope`, `Evidence`, `Finding`, `AssessmentRun`, `RunStatus`, `AuthorizationDecision` and `RunEvent` |
| `src/authorization.py` | Scope parsing, authorization codes and synthetic effective-destination validation |
| `src/application.py` | Lifecycle, validate all input, reuse passive collection and risk logic, publish result |
| `src/report.py`, `src/persistence.py` | Versioned legacy-shaped export, private temporary file, fsync and atomic replacement |
| `src/cli.py`, `agent.py`, `src/agent.py` | Argument parsing, rendering, exit codes, diagnostics and compatibility entry points |
| `src/brain.py` | Numeric evidence projection, optional analysis protocol and OpenAI adapter |

## Decisions

1. **Keep the assessment runner offline.** The previous target entry point combined active primitives without a shared transport policy. Its CLI path now returns a denial before performing I/O. Old network helpers preserve historical interfaces behind an unconditional guard. No authorization result can enable those helpers.
2. **Allocate one run ID per invocation.** Inventory inputs are per-call and in memory. Report file names include the run ID. A same-directory temporary file, file fsync and replace make publication atomic for readers. A process killed before replacement can leave a private temporary file. Directory fsync and cross-process metadata updates are outside this adapter contract. Legacy state paths are keyed by target hash for new writes and remain separate from the passive runner.
3. **Project at the AI boundary.** The optional API receives typed run findings and serializes only run-local evidence IDs, fixed kinds and bounded integer scores. An analysis result is advisory, untrusted text with no dispatch authority. No provider response is saved by the inventory application.
4. **Keep application and presentation separate.** A caller receives an `AssessmentRun` and can supply an event callback and a cancellation predicate. Events carry run ID, status and a fixed reason code. Cancellation is cooperative at offline stage boundaries. A non-interruptible local read or serialization may complete before the next checkpoint. Future job adapters can buffer events and preserve this contract.
5. **Compatibility is structural.** Keep legacy report counters and lists and pass through the passive entry point. Use a schema-version bump for opaque asset labels and provenance; do not ingest or overwrite old reports or audit logs.

The catalog and sample CVE mappings illustrate report plumbing. They are declared evidence, not confirmation of vendor applicability.


## Phase 03 target slice

`src/target_assessment.py` composes the existing authorization, event and atomic persistence contracts. `src/target_models.py` defines the typed request, TCP observations and declared industrial evidence. The only live transport is `src/tcp_observer.py`. Each connection is explicitly scoped to a single registered endpoint and checked before it opens. `src/target_evidence.py` normalizes observed/imported/simulated results, matches local advisory candidates and produces deterministic defensive recommendations without granting any permissions. See the [target guide](target-assessment.md) for operational boundaries.


## Phase 04 operator adapters

`src/operator_config.py` validates the local registry and constructs the same typed requests used by explicit assessment commands. The generated policy is checked in the core engine. `src/presentation.py` projects common run events, provenance and findings for the CLI and future Web adapters. The optional `src/tui.py` runs the existing assessment service on a worker and handles cooperative cancellation at engine boundaries. Packaging keeps Textual and AI dependencies outside the core install.


## IP-first adaptive state

`src/adaptive_state.py` projects a snapshot from TCP observations, declared identity, offline advisory candidates and operator selections. `RunEvent.assessment_state` and the target report carry the snapshot. `src/brain.py` answers typed, read-only questions from that state. `src/research.py` owns offline advisory inputs and candidates independently of the observer and authorization. Supplemental identity imports are target-bound and loaded before network I/O; no port signal can populate an identity field. Live services and any future read-only industrial adapter must go through separate scoped capability design.


## Phase 05 Siemens industrial intelligence

The [Siemens architecture and evidence guide](siemens-intelligence.md) defines separate identity parsing and normalization, advisory applicability and capability/recommendation projection. The existing engine validates target binding before transport, incorporates the Siemens view into assessment snapshots and renders the same result in CLI and TUI. No duplicate transport path or authorization rule is added.

## Release integration

`src/operator_cli.py` opens `src/tui.py` in interactive terminals. The terminal workbench is the primary adapter and shares requests, events and evidence with the CLI and optional Web. `src/assessment_plan.py` creates immutable bounded first-run scopes. The engine independently validates scope and authorization before allowing transport. `src/sessions.py` persists engine snapshots, assets, follow-up decisions and report references. `src/research_connectors.py` handles public advisory lookups separately from any target. `src/updates.py` reads public release data and verifies the bundle digest in the operator-run upgrade command.
