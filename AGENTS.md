# Engineering constraints

- Work on `feature/v2-foundation` or an isolated development branch. Preserve history and existing operator work. Publish only through authorized GitHub access. Do not merge to main.
- Keep the core offline-capable without account, API key, administrator privileges or runtime installation. Treat Python 3.11/3.12/3.13 and Linux x86_64/AArch64 as targets. Distinguish tested architectures from intended targets.
- Use only fixtures and isolated loopback services in automated assessment tests. No public assessment targets or physical PLCs.
- Every assessment transport stays behind exact scope, operation authorization and budgets. No automatic exploitation, credential attacks, protection bypass, industrial writes, state changes or arbitrary execution.
- Keep evidence, advisory applicability and confirmed findings distinct. Public research receives only public identifiers. Optional AI receives a minimal typed projection and has no assessment authority.
- Maintain `DEVELOPMENT_STATUS.md`, test each phase before committing, and record remaining limitations.
- Write all project-owned interfaces, diagnostics, reports, documentation, comments, tests, release materials, and PR descriptions in English. Preserve original external evidence and operator-provided data.
