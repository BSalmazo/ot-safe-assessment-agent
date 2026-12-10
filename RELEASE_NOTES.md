# OT Safe Assessment Agent v2.0.0-rc.10

Select local evidence files directly from the IP-first terminal workflow. The workbench recognizes supported exports, checks target association, hashes original files and skips duplicates. Attach evidence as an offline child of a completed assessment, or compare the assessed values with a separately obtained engineering reference.

Optional system TShark processes explicitly selected PCAPNG files and large classic captures offline. The workbench reports a bounded capture prefix when it uses one. Native classic PCAP, Wireshark exports, Nmap XML, Zeek logs, Suricata EVE, OPC UA DI, asset CSV and normalized vendor diagnostics remain available. No network capture starts implicitly.

Validation used previously recorded public industrial traffic and the existing architecture compatibility matrix. The resulting evidence distinguishes observed protocol framing, imported identity, simulation and operator reference comparisons. No owned physical PLC was connected to this development environment. The separate engineering comparison does not certify physical interoperability.

See the operational [readiness guide](docs/physical-equipment-readiness.md) and [RC9 comparison](docs/rc10-validation.md) in the source distribution. For a managed installation, use `otsafe update --channel prerelease --check` and `otsafe update --channel prerelease`.
