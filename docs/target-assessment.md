# Single-target assessment

Phase 03 adds `agent.py assess` to the shared Workbench. A request names one literal IP, a registered asset ID, at least one TCP port, a policy, a profile and one evidence source. The existing passive `inventory`, legacy passive wrapper and `doctor` still work.

## Offline demonstration

```bash
.venv/bin/python agent.py assess 192.0.2.10 \
  --asset-id sample-s7-1200 --policy config/policy_target_fixture.yaml \
  --fixture data/target_fixtures/s7-1200.json --port 102 --port 4840 \
  --mode full --events
```

This command writes a schema-v1 **single-target** report, separate from the existing inventory schema-v2 report. It reports simulated TCP/102 open, a protocol hypothesis, declared S7-1200 firmware 4.4.0, synthetic advisory candidate LAB-0001, and recommendations to verify applicability and review configuration. The simulated connection refusal on TCP/4840 is not a live observation. Confirmed vulnerability findings stay empty.

## Bounded live TCP availability

To try the shipped loopback policy, start an isolated local fixture on `127.0.0.1:18080`. For example, from a temporary directory in another terminal:

```bash
python3 -m http.server 18080 --bind 127.0.0.1
```

Then run from the checkout root:

```bash
.venv/bin/python agent.py assess 127.0.0.1 \
  --asset-id loopback-fixture --profile network_discovery \
  --policy config/policy_target_loopback.yaml --live --approve --port 18080 --events
```

The example listener is only used to observe TCP connectivity. The adapter sends no application data and cannot identify the listener as HTTP. A connection refusal, timeout, unreachable endpoint and other OS error are distinct results. A timeout does not imply a closed port. An open socket is a confirmed TCP observation, not an authenticated service, device or vulnerability finding.

For a registered authorized lab, configure the `network_discovery` mode, set `passive_only: false`, add `tcp_connect` to `allowed_actions`, and list the exact `asset_id`, IP and ports under `scope.tcp_targets`. The ID and IP must also match the general scope allowlists. By default, the adapter accepts IPv4 loopback/RFC1918 and IPv6 loopback/ULA. It rejects hostnames and unregistered endpoint tuples. Globally routable IPs require a separate `network.allow_public_tcp: true` opt-in and an exact host CIDR, in addition to the registered tuple and run approval. This path was tested only with a mocked connector. It validates the whole requested port set before the first connection and revalidates scope, approval, applicable change window and remaining budget before each connection. At most 32 distinct ports per run, one sequential attempt per port, 2 seconds per attempt and a 30-second ceiling on the policy observation budget. There are no DNS lookups, redirects, app requests, process launches or retries in this adapter.

## Modes and evidence

| Mode | Actual behavior |
|---|---|
| `quick` | Collect authorized TCP observations or read approved fixture rows, report conventional port hints, and identify missing identity/firmware. |
| `full` | Add local exact-family/firmware advisory correlation and a defensive configuration-review recommendation. The configuration review itself requires operator-provided evidence. No additional network action runs. |
| `interactive` | On a terminal, review the observations and select offline follow-ups. For non-interactive use, supply one or more `--check firmware_advisories` or `--check configuration_review` options. Choices do not expand transport permissions. |

Fixture files declare `target`, `asset_id`, `origin` (`simulated` or `imported`), a list of `{port, state}` service observations and an optional `device` with `family` and numeric dotted `firmware`. The fixture must match the requested ID and canonical literal IP. Missing port data is `not_observed`. The built-in catalog contains synthetic records only. A reviewed local advisory file supplied with `--advisory-catalog` accepts records with `id`, `family` and exact `firmware`. Imported evidence can only match non-synthetic entries. A candidate match still needs manufacturer applicability and hardware verification.

| Evidence | Provenance and confidence |
|---|---|
| Live TCP handshake or refusal | `live`, `observed`; TCP reachability only. |
| Fixture/import observation and device metadata | `simulated` or `imported`, `declared`. An injected test connector is also `simulated`. |
| Protocol hint | `hypothesis`, based solely on a conventional open port. TCP/102 alone does not establish Siemens identity. |
| Advisory candidate | `hypothesis`, based on an exact declared version match in the local catalog. |
| Configuration review | Manual defensive recommendation with prerequisites. No configuration is retrieved or changed. |

`--events` emits JSON Lines progress on stderr; terminal review prompts also use the terminal in interactive mode. Report status distinguishes completion, partial/inconclusive observations, exhausted budget and cancellation. A policy-denied or invalid run emits structured status without a report. Successful fixture reports remain labeled as simulated or imported. Exit codes: 0 complete, 1 partial/cancelled/failed, 2 invalid CLI syntax, 3 denied/unavailable. Reports retain an opaque target reference and omit the operator-provided raw address and name.

See the [IP-first product requirements](product-requirements.md) for supplemental identity import, the adaptive state model and deterministic report explanations.

## Supported capability matrix

| Capability | Status |
|---|---|
| Passive inventory, offline simulation and diagnostics | Operational |
| Single-target synthetic fixture and imported evidence | Operational with typed OT/offline inventory scope |
| Single-target live TCP connectivity | Operational with explicit discovery profile, endpoint allowlist and approval; tested on isolated IPv4 loopback |
| Protocol hints and offline advisory candidate correlation | Operational |
| Active service/banner or industrial protocol identification | Unavailable. Requires a separate read-only adapter, identity verification and policy design. |
| Web/API requests, credential or exploit workflows, remote shell, PLC changes, legacy automatic execution | Unavailable. The new pathway does not call legacy engines. |
| Live advisory lookup or Brain chat | Unavailable. Offline correlation and the optional existing analysis API are available independently. |
| Native ARM64 execution | Pending native CI execution; current tests use x86_64. |
