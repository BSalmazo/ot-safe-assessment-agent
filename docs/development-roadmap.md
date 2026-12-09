# Development roadmap

| Phase | Deliverable and release gate |
|---|---|
| 01 · Audit | Baseline `2b50e029a394a038a9ca7eee1b295f26ddf456bc`. Identified early network I/O, AI context leakage, shared runtime assets and startup installation. |
| 02 · Foundation | Offline runner, deny-by-default scope, inventory and event contracts, sanitized JSON/AI projections, isolated writes, offline tests and an ARM64 CI configuration. |
| 02B · Consolidation | Profile isolation, structured unavailability and dependency diagnostics, stable evidence references and [capability matrix](capability-matrix.md). |
| 03 · Target workflow | Scoped TCP-only observations, offline target evidence, deterministic recommendations and reports. |
| 04 · Storage and jobs | Versioned storage with transactional job/state updates, migration, retention, progress and cancellation integration. Verify compatibility against consumers of legacy JSON. |
| 04 · Operator experience | Installable CLI and optional Textual TUI share application events and report results. Web remains a future adapter. Require authentication, per-project isolation and tested accessibility before multiuser deployments. |
| 05 · Siemens evidence | Import offline S7-1200, S7-1500 and PLCSIM identification evidence with provenance. Require verified firmware/simulator fixtures and explicit review of a read-only transport contract before any simulator integration. |
| 06 · Platform and AI | Measure startup and resource use on target hardware, profile compatibility of optional extras, and validate analysis output against evidence IDs before rendering it. |

The [legacy migration plan](legacy-migration.md) tracks discovery, target and web assessment, lab demos, research and Brain chat through their prerequisite phases. Phase 04 adds operator interfaces to the single-target slice; legacy workflow migration remains incremental. ARM64 execution is a separate release-validation gate.

Phase 05 delivers the [offline Siemens identity and advisory layer](siemens-intelligence.md). The simulator and physical laboratory gates must be satisfied before publishing active identification compatibility.

Phase 05B adds bounded [offline capture and NodeSet2 diagnostic adapters](industrial-identification.md). Next validate a licensed isolated simulator and actual approved exports before implementing or claiming remotely validated PLC or simulator identity.

As fases 06–11 do RC acrescentam [pesquisa pública](security-research.md), [copiloto](copilot.md), [sessões](sessions.md), [Workbench Web](web.md), validação integrada e distribuição offline. O backlog mantém aquisição remota Siemens validada em simulador, edição Web de políticas, ingestão Web e conectores adicionais de documentação.
