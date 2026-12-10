# OT Safe Assessment Agent v2.0.0-rc.8

This prerelease adds a unified offline workflow for network inventory, protocol evidence, device identification and advisory review. Enter one IP and import recorded evidence from Nmap XML, Wireshark/TShark JSON and EK, Zeek connection JSON Lines and Suricata EVE flow logs.

- The Network workspace, reports and offline copilot retain decoder provenance and references. Historical port states, port-table hypotheses and decoder labels remain distinct. Raw payloads, peer addresses, hostnames and producer command lines are excluded from report projections.
- OPC UA Device Integration NodeSet2 properties can feed the generic identity model. Local vendor advisory rules can constrain exact hardware and keep simulated data from completing imported identity. Advisory dispositions remain candidates.
- The optional Python-Snap7 classic S7 lab reads synthetic CPU and module identification from its own loopback server and compares the values to fixture ground truth. PyModbus, asyncua and Mosquitto isolation workflows are preserved.

Four producers were exercised on controlled data. The 45-packet fixture covers four positive application labels, transport-only traffic on a conventional port and an out-of-scope flow. The pinned Snap7 fixture matched all four expected classification and identity fields. See the [architecture review](docs/architecture-integration-review.md) and [input guide](docs/inventory-evidence.md) in the source distribution for the exact validation scope and resource measurements.

The application keeps public and private live assessments within the existing bounded TCP authorization workflow. Siemens PLCSIM, S7 Plus, physical PLC identification, active industrial probing, authenticated firmware validation and operational-field classification accuracy remain unverified or unavailable.

Managed users can run `otsafe update --channel prerelease --check` and approve installation using `otsafe update --channel prerelease`. Install instructions are in `INSTALL.md`. Optional simulator packages are separate from the core offline wheelhouse.
