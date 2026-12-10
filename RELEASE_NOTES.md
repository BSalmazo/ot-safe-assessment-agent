# OT Safe Assessment Agent v2.0.0-rc.9

The terminal now opens an IP-first Operational Assessment workflow. Attach a local manifest to combine inventory exports, passive traffic evidence, device/security diagnostics and public CVE records in one scoped assessment. Use offline mode for historical work or review an already authorized bounded TCP connection separately.

- Evidence receipts record original acquisition time, source hash, channel and declared origin. Several exports from one capture contribute one acquisition. Device identity retains disagreements, stale observations and independent-channel corroboration. Simulation stays separate.
- The manifest can bind OPC UA DI NodeSet2, scoped asset CSV, normalized diagnostics, classic PCAP, Nmap XML, Wireshark/TShark exports, Zeek JSON connection logs and Suricata EVE flows.
- Offline CVE Record Format 5 logic reports potential applicability, explicit version exclusion, unmatched product or insufficient evidence. It leaves unsupported conditions and incomplete identity unverified.
- Public validation used anonymized operational HVAC traffic and a separate published S7 status capture. The HVAC slice yielded TPKT framing across two representations of one acquisition without establishing S7 identity. No physical target was contacted during development.

See `docs/operational-assessment.md` and `docs/rc9-validation.md` in the source distribution. Native proprietary engineering exports, PLCSIM and remote physical-device identification remain outside the validated coverage. Use `otsafe update --channel prerelease --check` to review the available update and `otsafe update --channel prerelease` to apply it.
