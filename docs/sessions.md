# Sessions and history

The operator interfaces save sessions in an SQLite database next to the configuration. Records contain an opaque asset key, transactional snapshots, final status, evidence references, recommendations and report filenames. First-time assessments create an internal asset only after explicit authorization. The history does not retain raw target IP addresses or evidence paths.

- **Assessment History** lists stored runs. **Resume Assessment** opens the selected snapshot or result in the current terminal workspace, where reports and deterministic copilot remain available.
- `otsafe sessions list --asset ALIAS` filters history. `otsafe sessions show ID` displays a partial or final state. `otsafe sessions compare ID1 ID2` compares TCP observations.
- `otsafe chat ID --topic identity` explains stored evidence and records conversation topics.
- `otsafe sessions resume ID` starts a linked execution for a registered scope after revalidating it. A first-run scope expires after one run. Review another scope in New Assessment to perform new work.
- `otsafe sessions backup FILE` creates a consistent backup and refuses an existing destination. `otsafe --config NEW/config.json sessions restore FILE` restores to a new database. Copy configuration and reports separately.
- `otsafe sessions prune --days 90` prunes completed sessions and related conversation and decisions. JSON reports remain on disk. A stopped process can leave a partial snapshot available for review.
