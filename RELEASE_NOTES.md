# OT Safe Assessment Agent v2.0.0-rc.5

The terminal workbench now includes a vendor-neutral protocol registry, target-bound industrial evidence, and separate identity, encryption, certificate, advisory and conflict views. Imported security modes remain distinct from observed transport protection. Existing Siemens and OPC UA offline import paths remain available.

Industrial Test Lab runs synthetic HTTP and verified HTTPS locally. The optional Mosquitto adapter validates one clean MQTT session. Lab endpoints bind to loopback and shut down after validation. The remote lab workflow compares files exported by an operator-owned private lab against independently recorded ground truth.

Managed installations can use the Updates menu or `otsafe update` to select a stable or prerelease channel, review notes, approve installation, and track progress. The updater checks its public GitHub origin, SHA-256, archive contents and installation before the new version is accepted. `otsafe rollback` restores the previous installed executable. Operator configuration, sessions and reports remain in place.

Active industrial discovery and physical PLC interoperability remain unavailable. Registered protocol names document transport and validation limits. The ordinary install includes no third-party simulator tools.

[Installation and update guide](INSTALL.md) · [Industrial lab guide](docs/industrial-lab.md) · [Capability matrix](docs/capability-matrix.md)
