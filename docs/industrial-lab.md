# Industrial Test Lab

The lab runs a short local validation and automatically stops its listener. No simulator is started during ordinary assessment, installation or update. All synthetic listeners bind to `127.0.0.1`. Physical equipment and internet-facing industrial targets are outside this lab workflow.

## Local validation

Open **Industrial Test Lab** in `otsafe`, select an adapter, and choose **Start and validate**. Review observed fields and choose **Save evidence** to export the synthetic record. The CLI provides the same adapter registry.

```bash
otsafe protocols
otsafe lab list
otsafe lab run http
otsafe lab run https --save https-evidence.json
otsafe lab run mqtt
otsafe assess 127.0.0.1 --offline --industrial-evidence https-evidence.json
```

The HTTP adapter checks a fixed synthetic health marker. HTTPS uses a temporary certificate and verifies it and the exact loopback IP before requesting the marker. It records the negotiated TLS version, cipher, certificate fingerprint, subject, issuer and validity boundary. The optional MQTT adapter starts Mosquitto with a temporary loopback-only configuration and checks a clean MQTT 3.1.1 CONNECT/CONNACK exchange. It sends a normal DISCONNECT and does not subscribe or publish. Recorded identities and markers are synthetic. Optional `openssl` and `mosquitto` executables are obtained separately from the operator's distribution or their official projects.

## Owned remote lab

Run the loopback lab on your own private host and use your existing VPN or administrative file-transfer channel to retrieve its result. The application opens no remote lab listener and performs no remote protocol requests. The private IP is a record label and a scope check. A saved record alone cannot prove ownership or establish that a remote endpoint is reachable. Keep separate ground truth describing the expected synthetic configuration.

```bash
# On the operator-owned lab host
otsafe lab run https --record-for 10.40.0.12 --save owned-lab.json
# After transferring the file over your existing private channel
otsafe lab compare examples/data/industrial_fixtures/private-https-ground-truth.json owned-lab.json
```

Comparison requires one matching RFC 1918 or ULA address, a supported lab adapter and simulated evidence. The result reports the expected and recorded values for each field. TUI comparison accepts the same local files. Public addresses, mismatched targets and unsimulated evidence are rejected.

## Simulator inventory

Versions below were reviewed against public project or package metadata. Only the listed loopback checks were exercised. Runtime cost reflects dependency footprint. Throughput and memory were not benchmarked.

| Candidate | Reviewed release and license | Platform and maintenance | RC.5 result |
|---|---|---|---|
| Python HTTPServer | CPython 3.11–3.13, PSF License | Stdlib on x86_64 and AArch64. Minimal dependency footprint. | Plain HTTP and verified HTTPS loopback health check. HTTPS requires external OpenSSL. |
| Eclipse Mosquitto | 2.1.4 upstream, EPL-2.0 or EDL-1.0 | Native distribution package with TLS and platform libraries. Local Debian testing used 2.0.21. | Clean MQTT 3.1.1 session. MQTTS is unvalidated. |
| Conpot | PyPI 0.6.0, GPL-2.0 | PyPI distribution dates to 2018. Repository activity continues. Multi-protocol server and dependency stack merit separate deployment and review. | Candidate only. No integration or ARM64 claim. |
| Python-Snap7 | 3.8.0, MIT | Python 3.11+. Review its server features and target wheels or source build before deploying. | Candidate only. S7 connection and hardware behavior unvalidated. |
| PyModbus | 3.16.3, BSD-3-Clause | Python 3.10+. Optional simulator separately installable. | Candidate only. Modbus runtime unvalidated. |
| asyncua | 2.2.0, LGPL-3.0-or-later | Python 3.11+. Async stack and security dependencies need an isolated lab test. | Candidate only. Existing OPC UA DI import remains offline. |
| open62541 | 1.5.10, MPL-2.0 | Native C build. Verify ARM64 packaging, TLS backend and profile flags. | Candidate only. No interoperability claim. |

## Evidence and advisories

See `data/industrial_fixtures/` in the source tree, or `examples/data/industrial_fixtures/` inside the offline bundle. The gateway shows a plain transport observation. The OPC UA example supplies a security mode and leaves encryption unknown. The HTTPS adapter generates observed TLS and certificate metadata. The normalized evidence contract retains source, reference, timestamp and conflicting observations without automatically confirming identity.

Use `--industrial-catalog FILE` with `--industrial-evidence FILE` for a curated local vendor advisory catalog. Rows use `id`, `manufacturer`, `product_family`, numeric `from` and exclusive `before` firmware bounds, official HTTPS `source`, timezone-aware `published_at`, `severity` and `remediation`. Supported source domains cover Siemens, Schneider Electric, Rockwell, ABB, Omron, Mitsubishi Electric, CISA, NVD and CVE.org. The comparator performs local exact product matching with a version-range check. Missing or conflicting firmware leaves applicability unverified. It sends no target data and creates no confirmed findings.

## RC.6 Modbus mark and scope

The built-in Modbus TCP lab starts a synthetic loopback listener and performs one Basic Device Identification exchange. The responder has no register, write or process operations. The workbench compares the returned vendor, product and device revision with its synthetic profile. Reported device revision stays separate from firmware. Choose **Review as assessment** after a lab validation to save an offline session and report from the same record.

Classic PCAP analysis recognizes a complete and promptly matching Basic Device Identification request and response, even on a nonstandard port. It matches the scoped endpoint pair, transaction and unit. Only the structural observation is exported. Device strings, peer addresses and payload are omitted. Segmented exchanges, mismatches and frames outside the correlation window do not establish this observation. The lab case does not establish interoperability with physical devices or external Modbus simulators.
