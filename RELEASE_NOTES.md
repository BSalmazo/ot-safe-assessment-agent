# OT Safe Assessment Agent v2.0.0-rc.7

RC.7 adds two optional external simulators to the existing terminal Test Lab. PyModbus supplies Basic Device Identification over loopback. asyncua supplies OPC UA device diagnostics in both plain and certificate-pinned SignAndEncrypt profiles. The workbench compares the observed fields with synthetic ground truth and reports missing, incorrect, and unobserved values. Review the exact loopback scope before starting each external simulator and save successful results as an offline assessment.

Classic PCAP classification recognizes matched Modbus identification, OPC UA HEL/ACK, and clean MQTT 3.1.1 exchanges independently of the conventional port. Its bounded TCP window handles short split and reordered frames and rejects conflicting overlap. It exports structural metadata without URLs, device object strings, or client identifiers.

The report and copilot explain recorded identity, unknown fields, protection settings, and advisory applicability from the same evidence. Live target authorization and bounded TCP-only assessment are unchanged. No physical-device interoperability or MQTTS decryption claim is made.

[Industrial lab](docs/industrial-lab.md) · [Capability matrix](docs/capability-matrix.md) · [Installation](INSTALL.md)
