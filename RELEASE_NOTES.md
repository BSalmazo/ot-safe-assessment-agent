# OT Safe Assessment Agent v2.0.0-rc.11

This candidate addresses the RC10 operator's TCP-only Modbus demonstration assessment. Quick, Full and Interactive use the same authorized transport scope. Full reviews available offline evidence, and Interactive adds guided review and evidence attachment. Each result identifies current connections, historical protocols, and missing evidence separately.

- A linked offline assessment retains previously observed TCP evidence as history and adds no new connection.
- A matched historical classic-PCAP Modbus Basic Device Identification exchange can contribute reported manufacturer, product code and device revision. Firmware and physical identity require separate evidence.
- Advisory and protection reviews identify the supplied source or missing prerequisite.
- The terminal presents a compact form, readable result groups, and a human-readable `otsafe doctor` view. Use `otsafe doctor --format json` for automation.

See `docs/rc11-operator-review.md` for the before-and-after comparison and protected evidence prerequisites. The public demonstration service was not contacted during development. For a managed installation, use `otsafe update --channel prerelease --check` and `otsafe update --channel prerelease`.
