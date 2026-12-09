# Security model

## Assessment boundary

Phase 02B shipped an offline runner. Phase 03 adds a separately authorized TCP connectivity adapter. Every inventory row must have a unique ID and a literal address, and must match both asset and subnet allowlists. Missing scope, invalid policy, unknown assets, disallowed operations and expired budgets fail closed. The change window uses host local time and supports crossing midnight. The policy timeout is a cooperative local processing budget in this phase. Default OT operation is passive. The offline analysis profile requires explicit approval for its synthetic banner. The central policy intersects the declared operations with one independent typed profile, as described below. The new adapter is the only path that can authorize a live operation, through `authorize_tcp` and an exact asset/IP/port binding. Other eligible network operations still return `network_disabled`.

| Policy mode | Profile capability | Policy requirements |
|---|---|---|
| `offline_analysis` | Local inventory, optional simulated banner | Inventory allowlists, local budget and explicit simulation approval |
| `network_discovery` | Discovery only | Discovery-specific assets, endpoints and budget for a future read-only adapter |
| `ot_assessment` | Passive inventory, reserved read-only OT operation | Passive by default; any future active read requires explicit scope and read-only safety controls |
| `authorized_lab` | Lab operations only | Isolated lab scope and independently reviewed actions before any future adapter |
| `web_api_assessment` | Web/API operations only | Endpoint, redirect, TLS and request policy before any future adapter |

A globally routable TCP endpoint additionally needs the policy's `allow_public_tcp` opt-in and an exact host CIDR. Private and public endpoints both require the registered asset/IP/port tuple and explicit approval. Adaptive snapshots and the deterministic Brain are consumers of assessment results and cannot grant transport capability.

Legacy mode aliases remain accepted where their scope is valid. They never broaden profile permissions.

Effective destination validation takes an operation scope, an inventoried asset, a literal HTTP(S) URL, a caller-supplied effective IP and an applicable budget. Redirect validation checks origin continuity, including scheme and port. The checker performs no DNS or I/O. Even valid inputs produce a network denial because no HTTP transport is enabled. A future adapter must bind validated endpoints to the actual connection, recheck every hop and enforce connection cancellation. A string supplied by a caller is not proof of the connected peer.

## Entry-point inventory

| Entry point | Enforcement |
|---|---|
| `agent.py assess` | Offline evidence, or explicit live approval followed by preflight of all registered endpoint tuples and authorization again before each TCP handshake |
| `agent.py TARGET` and its former flags | Structured unavailable response before loading policy, resolving names or discovering tooling |
| `src/agent.py`, inventory API | Passive scope and budget checks; structured denial for old network flags; no legacy network imports |
| `scripts/demo_lab_proof.sh`, `demo_ctf_flag.sh`, `run_htb_objectives.sh` | Forward to CLI denial without starting a fixture or installing packages |
| Connectivity, Nmap, recon and web adapters | Guard at ping/TCP, Nmap execution, HTTP fetch and external-tool boundaries |
| Legacy objective, CTF, proof and autonomous engines | Disable HTTP, FTP, SSH and runner dispatch at their entry boundaries |
| CVE research | Deny live lookup and external helper execution |
| `scripts/lab_hmi.py` | Standalone loopback fixture only; not a Workbench route |
| Brain | Provider egress only when a caller explicitly supplies a client to the analysis API; separate from assessment authorization |
| Explicit provisioning utilities | Installation and updates are outside assessment execution |

These controls govern supported entry points and repository-owned transports. A user with local code execution can still run arbitrary Python or third-party tools. Deployment sandboxing remains a separate control.

## Evidence handling and persistence

Inventory metadata is untrusted. JSON export uses opaque asset aliases, catalog-authored text and bounded facts; the AI client receives a narrower numeric projection. Do not copy raw reports or credentials into provider requests. Provider failures expose status codes rather than exception details. Core runs generate no raw evidence dumps, shared runtime asset file or credential cache. Legacy files can contain material captured by earlier releases and are not redacted retroactively. Operators should protect existing legacy files and configured provider credentials according to their retention and access policy.

The current state adapter uses atomic replacement. Concurrent use of the same legacy state key would still need transactions or locking to preserve read-modify-write updates. The passive pipeline does not use this mutable state.

## Release candidate controls

A reviewed first-run scope expires after one run. The first-run scope permits an exact address and one TCP port with no application payload. The same review and explicit authorization apply to private and public scopes, with an explicit public-scope confirmation. The history uses an opaque asset alias and the copilot cannot authorize transport.

The optional Web service binds to loopback and requires an ephemeral token and matching origin. Public research receives only validated public CVE references. Optional OpenAI egress is limited to sanitized fact types, confidence and numeric references. HTML exports escape evidence and CSV protects against spreadsheet formulas.
