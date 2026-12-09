# OT Safe Assessment Agent

**Release candidate 2.0.0-rc.2.** Consulte [instalação e upgrade](INSTALL.md) ou [notas do RC](RELEASE_NOTES.md). A interface local não exige conta, senha ou provedor de IA.

Local assessment foundation for authorized OT work. The Workbench supports passive inventory reporting and a bounded single-target workflow using offline evidence or authorized TCP connections. Linux x86_64 and AArch64 are target platforms for Python 3.11 and 3.12.

## Installed operator CLI

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
otsafe
otsafe doctor
otsafe config add sample-s7-1200 192.0.2.10   --fixture data/target_fixtures/s7-1200.json --port 102
otsafe sample-s7-1200
otsafe assess sample-s7-1200 --format json
otsafe reports
```

Install `.[tui]` to use `otsafe tui`. Registration by fixture is offline. Live connectivity must be explicitly authorized for the exact registered IP and port set. The [operator guide](docs/operator-workbench.md) covers reusable configuration, the TUI, capability status and measurements.

## Install and run

From the checkout root:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-core.txt
.venv/bin/python agent.py doctor
.venv/bin/python agent.py inventory --assets data/assets_example.json --policy config/policy.yaml
```

Doctor emits JSON with platform and Python details, installed and missing dependencies, and Workbench feature support. The example analyzes two synthetic assets and prints the path to a JSON report. Inventory IDs and addresses are checked against the policy. A failed or denied run emits structured JSON on stderr. Status codes are 0 for success, 1 for execution failure, 2 for CLI syntax errors, and 3 for policy denial. Use `--output-dir` to place reports outside the checkout.

The legacy passive command `python src/agent.py --assets … --policy …` remains available. The approved banner simulation uses `config/policy_simulated_active.yaml` and the existing `--try-active-check --active-approved` flags; it performs no network I/O.

## Single-target assessment

```bash
.venv/bin/python agent.py assess 192.0.2.10 --asset-id sample-s7-1200   --policy config/policy_target_fixture.yaml --fixture data/target_fixtures/s7-1200.json   --port 102 --port 4840 --mode full --events
```

The [target assessment guide](docs/target-assessment.md) describes the simulated demo, explicit live loopback flow, Quick/Full/Interactive modes and evidence trust levels.

See [IP-first product requirements](docs/product-requirements.md) for the evidence model, supplemental identity import, explicit public endpoint policy and Siemens validation gates.

See the [Siemens intelligence guide](docs/siemens-intelligence.md) for target-bound offline identity, advisory applicability and simulator validation status.

See the [industrial identification and laboratory guide](docs/industrial-identification.md) for offline PCAP and OPC UA DI diagnostic imports.

## Histórico, pesquisa e Workbench Web

```bash
otsafe sessions list
otsafe web
otsafe research CVE-2024-12345 --source nvd
```

A Web escuta em loopback e usa o mesmo escopo que CLI e TUI. A URL impressa no terminal abre a sessão local. O cache de pesquisa funciona offline; `--online` autoriza uma consulta pública por CVE, sem enviar dados do alvo. O copiloto funciona sem IA e pode usar OpenAI explicitamente pela CLI.

- [Workbench local](docs/web.md)
- [Sessões, backup e retenção](docs/sessions.md)
- [Pesquisa e cache](docs/security-research.md)
- [Copiloto e egress opcional](docs/copilot.md)

## Migration from the audited baseline

Target-based invocations and legacy lab proof, flag and objective options return a structured unavailable result with exit code 3. Run `python agent.py legacy FEATURE` for feature-specific migration details. The new `assess` command uses only the bounded TCP adapter when live collection is explicitly selected. Legacy network helpers are disabled at their I/O boundaries; former demos return denial before starting a server. `scripts/lab_hmi.py` remains a standalone loopback fixture. The HMI fixture is never launched by the Workbench.

Reports keep the legacy top-level summary and result lists. Schema version 2 adds a run ID, a status and numeric evidence IDs. Exported asset labels are run-local aliases. Reports omit raw inventory identifiers, addresses, zones, arbitrary text and credentials. Old data files are left in place; the passive workflow does not import historical assessment state or knowledge. Errors and lifecycle events replace the old shared audit/decision log writes for this workflow.

The Python API optionally accepts an analysis client through `src.brain.analyze_findings`; the CLI inventory command works fully offline. The old target-based Brain chat is temporarily unavailable. The secret-sharing flag is deprecated. `requirements.txt` remains the historical full dependency list; passive development needs only the core and test requirements. Package installation is an explicit step. The historical Linux updater and CAI installer are separate provisioning utilities.

## Development

```bash
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
PATH="$PWD/.venv/bin:$PATH" bash scripts/run_mvp.sh
PATH="$PWD/.venv/bin:$PATH" bash scripts/demo_simulation.sh
```

- [Architecture](docs/architecture.md)
- [Security model](docs/security-model.md)
- [Development roadmap](docs/development-roadmap.md)
- [ARM64 compatibility](docs/arm64-compatibility.md)
- [Capability matrix](docs/capability-matrix.md)
- [Legacy migration](docs/legacy-migration.md)
- [Changelog](CHANGELOG.md)
