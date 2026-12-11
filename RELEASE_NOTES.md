# OT Safe Assessment Agent v2.0.0-rc.14

RC14 brings managed discovery to the installed workbench. Start the bundled disconnected lab, enter its target IP, select **Isolated Lab**, review the fixed scope and approve the run. No analyst account or API key is required.

| Method | Scope and evidence |
|---|---|
| Quick Assessment | A short inventory and coverage summary. Advanced scope can authorize one exact TCP connection with zero application bytes. |
| Full Assessment | Available approved evidence, historical inventory, device identity, protection review and advisory applicability. |
| Passive Assessment | Managed capture and local evidence analysis without target connections. |
| Isolated Lab | Managed Nmap TCP connectivity on a fixed list of eight approved ports in a disconnected loopback environment. |

The included lab has three reachable services in scope and one listening port outside scope. The workbench keeps the unknown service and reports TCP reachability separately from port-based application hypotheses. Copilot and the HTML report explain the evidence needed to establish an application, product or firmware version. The inventory includes Nmap provenance and a SHA-256 digest of the tool output.

The advisory workflow uses established product and firmware evidence to compare published CVE records. Automatic online retrieval requires explicit approval and an eligible public CVE identifier. NVD and CVE Services are available for public identifier research. CISA ICS and vendor sources are supported as offline references. See **INSTALL.md** for offline and online installation, the lab launcher and rollback. See **VALIDATION.md** for installed acceptance results.
