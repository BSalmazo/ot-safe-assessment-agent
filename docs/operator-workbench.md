# Operator workbench

Install the core separately from the optional UI:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
# Optional terminal interface
python -m pip install '.[tui]'
```

## Register a target once

In an interactive terminal, run `otsafe` to open the dashboard. Use Up and Down to move in the sidebar and Enter to open a view. Use F2 to return to the sidebar or to the compact section menu on narrow screens. Tab and Shift+Tab move focus. Escape returns to the previous view, F1 opens contextual help and Ctrl+Q exits after any active run has been stopped or completed. Ctrl+N opens New assessment, Ctrl+R opens Reports, and Ctrl+P shows run status.

New assessment accepts one authorized IP. Review shows the exact scope. Choose the separate authorization or decline action. Run status shows which work ran, evidence counts and the completion reason. Resume assessment reopens previously saved evidence and starts no new target activity.

Reports use friendly names. Summary displays the readable result, Evidence contains expandable records, and Advanced provides raw JSON, JSON/HTML/CSV export and the saved path. Use Left and Right on the report tabs or report reading panes. Focus the content pane for Page Up, Page Down, Home and End. The local copilot accepts a suggested question or a supported topic such as identity, protocol, advisories or next steps.

Commands default to `${XDG_CONFIG_HOME:-$HOME/.config}/otsafe/config.json`. Use a separate config file for an example or lab so its policies and reports stay isolated.

```bash
otsafe
otsafe doctor
otsafe --config ./lab/config.json config init
otsafe --config ./lab/config.json config add sample-s7-1200 192.0.2.10 \
  --fixture data/target_fixtures/s7-1200.json --port 102 --port 4840
otsafe --config ./lab/config.json config preferences --mode full
otsafe --config ./lab/config.json sample-s7-1200
otsafe --config ./lab/config.json assess 192.0.2.10 --format json --events
otsafe --config ./lab/config.json reports
otsafe --config ./lab/config.json tui
```

After registration in the default configuration, the short form is simply `otsafe sample-s7-1200` or `otsafe assess 192.0.2.10`. A target name must match the fixture's `asset_id`. Output mode `plain` provides a terminal summary; `json` produces one result object on stdout. `--events` emits JSON Lines on stderr. JSON/event automation for interactive mode must supply `--check` options rather than prompting. Report filenames can be looked up with `otsafe reports --show FILENAME`.

The fully explicit `otsafe assess IP --asset-id … --policy … --port … --fixture …` path and the existing commands in the [target guide](target-assessment.md) are still supported. Explicit options cannot widen a saved registration. They require a complete explicit request and policy. When no saved scope matches a literal IP, a first-run scope can be reviewed using `--review`. Noninteractive execution requires `--approve` and public IPs require `--allow-public` in the CLI.

For a real but local demonstration, start an isolated loopback listener on TCP/18080 first. The approved address and port are registered explicitly:

```bash
otsafe --config ./lab/config.json config add local-check 127.0.0.1 \
  --authorize-live --port 18080 --timeout-ms 3000
otsafe --config ./lab/config.json local-check
otsafe --config ./lab/config.json config remove local-check
```

`--authorize-live` persists explicit approval only for the exact IP and ports in that registration. The generated policy restricts the profile to scoped TCP connectivity, and the engine revalidates it before I/O. A private IP alone grants no permission. Public endpoints require the additional `--allow-public` option at registration, and the engine requires an exact host CIDR and an exact authorized endpoint. No public endpoint was contacted in validation. Treat this local config like an authorization policy. Remove a target to revoke future launches; removing it does not interrupt an already running assessment. When a registration needs a different scope, remove it and register the replacement. Do not have several operators edit the same file concurrently.

## Configuration schema

Create and inspect settings with `config init`, `config add`, `config preferences`, `config show` and `config remove`. The Config tab can register a target using the same validator. Defaults and report destination can be changed through `config preferences`.

```json
{
  "schema_version": 1,
  "preferences": {
    "mode": "full",
    "output_format": "plain",
    "reports_dir": "reports",
    "ai_model": null
  },
  "targets": {
    "sample-s7-1200": {
      "ip": "192.0.2.10",
      "ports": [102, 4840],
      "fixture": "../data/target_fixtures/s7-1200.json",
      "authorized_live": false,
      "timeout_ms": 3000
    }
  }
}
```

Relative paths are relative to the config file. `config add` resolves a supplied fixture relative to the invocation directory. Each record selects exactly one source: an offline fixture or approved live TCP. `timeout_ms` is the overall observation budget; the engine's per-attempt cap still applies. Unknown keys are rejected, including credential fields. The optional AI model field records a preference; it neither enables a provider nor reads or stores credentials.

## Textual screens

The Dashboard lists target availability. **New** selects a registered target and mode. **Progress** renders shared engine events; press Ctrl+X or use **Stop after current operation** for cooperative cancellation. An in-flight TCP handshake may finish or time out before the next cancellation check. **Services**, **Findings** and **Follow-ups** separate observed TCP states, hypotheses, declared identity and recommendations. **Reports** previews local JSON. **Config** and **Doctor** provide registration and diagnostics.

Tab or click to navigate. Shortcuts include Ctrl+N for New, Ctrl+P for Progress, Ctrl+R for Reports, Ctrl+G for Config and Ctrl+D for Doctor. In TUI Interactive mode select offline checks before starting. The CLI can also prompt for a selection after observation when attached to a terminal and using plain output. Both use the same engine and never authorize extra network actions through those selections.

See [IP-first requirements](product-requirements.md) for the shared adaptive state, typed explanations and additional identity evidence.

## Capability matrix

| Capability | Status |
|---|---|
| Installed CLI, configured lookup by name/IP, passive inventory and diagnostics | Operational without UI or AI packages |
| Synthetic and imported target assessments, bounded live TCP endpoints | Operational with a validated policy and explicit authorization for live TCP |
| Plain results, JSON and JSON Lines progress; local report listing and preview | Operational |
| Dashboard, registration, worker-backed assessment, evidence views and report history | Operational with the Textual extra |
| Protocol hints, offline advisory candidates and defensive follow-ups | Operational; hypotheses and declared evidence are labeled |
| Active OT/service identification, Web/API assessment, live advisory lookup, Brain chat and legacy autonomous execution | Unavailable |
| Future Web UI and native ARM64 runtime validation | Pending; the presentation contract is shared, and CI includes native ARM64 targets |

## Measured performance

Linux x86_64, CPython 3.12.14. CLI results use 25 subprocess repetitions after warm-up; the offline case includes report writing. Headless Textual startup includes import through dashboard mount, with 10 runs. Keyboard testing held a simulated worker open and included Textual Pilot input and settling overhead. These are local samples, not ARM64 measurements.

| Measurement | Phase 03 median / p95 | Phase 04 median / p95 |
|---|---:|---:|
| CLI without arguments | — | 57.7 / 85.2 ms |
| CLI help | 74.0 / 100.1 ms | 60.8 / 69.1 ms |
| First CLI progress event | — | 53.0 / 60.9 ms |
| Full offline assessment and report | 80.2 / 112.8 ms | 76.7 / 116.8 ms |
| TUI headless startup | — | 327.7 / 366.2 ms |
| Tab switch while the synthetic worker remained active | — | 403.4 / 421.8 ms |

Peak RSS was 16.6 MiB for the observed CLI child processes and 33.9 MiB for headless TUI runs. The offline median decreased in this sample and its p95 increased by 4.0 ms.
