# Legacy migration and Phase 02B review

Use `python agent.py legacy FEATURE` to query an unavailable feature. The new [single-target workflow](target-assessment.md) provides scoped TCP connectivity and offline correlation. The older target-first syntax and former network flags still receive JSON on stderr and exit code 3. The response includes `status: unavailable`, a feature ID, reason, message, prerequisites and planned phase. The old script wrappers now identify the specific lab capability. These are compatibility responses and never start an assessment.

| Feature | Restoration path | Phase |
|---|---|---|
| Target CLI, output views and history | Preserve offline wrappers. Build a shared job store, lifecycle and presenters before composing individually approved adapters. | 03 then 04+ |
| Discovery | Support offline fingerprint fixtures first. Any future read-only discovery needs endpoint binding, cancellation and scoped operation budgets. | 05+ |
| OT and Siemens | Add declared inventory and offline evidence before considering any approved read-only simulator workflow. Maintain passive default and independent OT capability. | 05 |
| Web/API | Import safe local observations first. A future defensive request adapter needs approved endpoints, redirects, TLS identity and limits. | 05+ |
| Lab proof, flag and objective demos | Recreate supported synthetic semantics with isolated fixtures and clear provenance. Consolidate only individually reviewed non-destructive operations. | 05+ |
| CVE research | Add local advisory data and provenance first; review separate egress policy before live enrichment. | 05+ |
| Brain and chat | Keep interpretation callable with the provider-neutral client protocol. Before chat, add job-scoped context, sanitized outbound data and response validation. | 06 |

The autonomous workflow requires migration. Preserve useful reporting, stop explanations and progress in bounded defensive jobs with sanitized outputs. The raw secret-sharing flag remains deprecated.

## Confirmed defects and corrections

- Authorization accepted a manually constructed scope with an unknown profile for inventory, and evaluated the generic network operation before checking the operation allowlist. It now requires an enumerated profile and the intersection of profile capabilities and declared operations. Default OT policy authorizes passive inventory only. All network capabilities still have an independent release-level denial.
- The previous doctor could present installed tools as if they were ready to drive an assessment. It now reports platform, interpreter, required and optional dependencies, installation state, Workbench support and feature availability. Module discovery and version metadata do not import provider modules or verify the executability of optional tools.
- Brain silently reassigned evidence IDs by result position. It now preserves the report IDs across slices and ordering, rejects invalid or duplicate IDs and retains the outbound canonical projection check.
- The offline simulation computed a banner result and discarded it. Its report now includes a count of simulated banner checks without exporting banner payloads.
- Excessively nested inventory or policy data could escape the structured error path as `RecursionError`. Both parsers now return a bounded reason through the existing failure contract.
- Legacy denials previously returned a generic policy error. Unavailable capabilities are now distinct from a policy-denied inventory run and carry migration guidance.

## Reviewed boundaries and limitations

Run IDs, private same-directory temp files and atomic replace protect current report publication. Forced termination can leave an orphan temporary file, and the adapter does not provide power-loss durability or serialized updates to the same legacy state key. The passive runner does not use mutable legacy state. Current JSON compatibility is structural; schema v2 deliberately omits zone and stable raw asset identity. A migration of stored files and historical consumer verification remains open.

The guard tests for target CLI, HTTP, Nmap, FTP, SSH, research, legacy demos and the autonomous runner check refusal, not successful migration. Destination and redirect checks use synthetic values and do not prove transport identity, connection binding or real deadlines. Report sanitation and Brain egress tests use synthetic secrets and confirm the current projection only. The suite does not verify native ARM64, runtime compatibility of optional vendor tools, simulator interoperability, a live provider or the old installer paths.
